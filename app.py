import hashlib
import hmac
import html

import pandas as pd
import plotly.express as px
import streamlit as st

import assistant

st.set_page_config(page_title="Priorisation des vulnérabilités", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")

ORDRE = ["Critique", "Haut", "Moyen", "Faible"]
COULEURS = {"Critique": "#f5365c", "Haut": "#fb6340", "Moyen": "#ffd600", "Faible": "#2dce89"}
COUL_RISK = {"Critical": "#f5365c", "High": "#fb6340", "Medium": "#ffd600"}
TOUS = ("Direction", "RSSI", "Analyste")
PAGES = {
    "Accueil": TOUS,
    "Tableau de bord": TOUS,
    "Priorisation (ML)": TOUS,
    "Assistant IA": TOUS,
    "Détail des vulnérabilités": ("RSSI", "Analyste"),
    "À propos": TOUS,
}
ICONES = {"Accueil": "🏠", "Tableau de bord": "📊", "Priorisation (ML)": "🎯", "Assistant IA": "🤖",
          "Détail des vulnérabilités": "📋", "À propos": "ℹ️"}
LABELS = {"Accueil": "Accueil", "Tableau de bord": "Tableau de bord", "Priorisation (ML)": "Priorisation",
          "Détail des vulnérabilités": "Détail", "À propos": "À propos"}
DEGRADES = ["linear-gradient(87deg,#5e72e4,#825ee4)", "linear-gradient(87deg,#f5365c,#f56036)",
            "linear-gradient(87deg,#11cdef,#1171ef)", "linear-gradient(87deg,#172b4d,#1a174d)"]

CSS = """
<style>
.stApp{background:#f4f5f7}
[data-testid="stHeader"]{background:transparent}
.block-container{padding-top:2rem}
[data-testid="stSidebar"]{background:#fff;box-shadow:0 0 2rem rgba(136,152,170,.15)}
[data-testid="stSidebar"] button{width:100%;justify-content:flex-start;border:0;background:transparent;
  color:#525f7f;font-weight:600;box-shadow:none}
[data-testid="stSidebar"] button[kind="primary"],[data-testid="stSidebar"] [data-testid="stBaseButton-primary"]
  {background:#f6f9fc;color:#5e72e4}
[data-testid="stVerticalBlockBorderWrapper"]{background:#fff;border:0;border-radius:.5rem;
  box-shadow:0 0 2rem rgba(136,152,170,.15)}
.kpi{border-radius:.5rem;padding:1.1rem 1.3rem;color:#fff;box-shadow:0 4px 6px rgba(50,50,93,.11)}
.kpi small{opacity:.85;text-transform:uppercase;font-size:.7rem;letter-spacing:.08em}
.kpi h2{margin:.2rem 0 0;color:#fff;font-size:2rem}
.barre{height:6px;border-radius:3px;background:#e9ecef}.barre>div{height:100%;border-radius:3px}
.logo{font-weight:700;color:#32325d;font-size:1.05rem;padding:.5rem .2rem}
.titre{color:#32325d;font-weight:700;margin:0 0 1rem}
</style>
"""


# ---------- Authentification ----------
def hacher(mdp, sel):
    return hashlib.pbkdf2_hmac("sha256", mdp.encode(), bytes.fromhex(sel), 200_000).hex()


def identifiants_configures():
    try:
        return "utilisateurs" in st.secrets
    except Exception:
        return False


def verifier(identifiant, mdp):
    try:
        u = st.secrets["utilisateurs"][identifiant]
        if hmac.compare_digest(hacher(mdp, u["sel"]), u["hash"]):
            return {"nom": u["nom"], "role": u["role"]}
    except Exception:
        pass
    return None


def page_connexion():
    st.title("Plateforme de gestion et de priorisation des vulnérabilités")
    st.caption("Accès réservé aux décideurs et aux responsables habilités.")
    if not identifiants_configures():
        st.error("Aucun compte n'est configuré (secrets manquants).")
        st.stop()
    if st.session_state.get("essais", 0) >= 5:
        st.error("Trop de tentatives. Rechargez la page pour réessayer.")
        st.stop()
    with st.form("connexion"):
        identifiant = st.text_input("Identifiant")
        mdp = st.text_input("Mot de passe", type="password")
        envoi = st.form_submit_button("Se connecter")
    if envoi:
        user = verifier(identifiant.strip().lower(), mdp)
        if user:
            st.session_state["user"] = user
            st.session_state["essais"] = 0
            st.rerun()
        st.session_state["essais"] = st.session_state.get("essais", 0) + 1
        st.error("Identifiant ou mot de passe incorrect.")


# ---------- Données et composants ----------
@st.cache_data
def charger():
    scan = pd.read_csv("scan_t1_anonymise.csv")
    scan.columns = ["ID", "Vulnérabilité"]
    scan["Gravité"] = (
        scan["ID"].astype(str).str[0].map({"C": "Critique", "H": "Haut", "M": "Moyen"}).fillna("Faible")
    )
    return scan, pd.read_csv("classement_priorisation.csv")


def tracer(fig):
    try:
        st.plotly_chart(fig, width="stretch")
    except TypeError:
        st.plotly_chart(fig, use_container_width=True)


def tableau(df):
    try:
        st.dataframe(df, width="stretch")
    except TypeError:
        st.dataframe(df, use_container_width=True)


def kpi(titre, valeur, degrade):
    return (f'<div class="kpi" style="background:{degrade}"><small>{titre}</small>'
            f'<h2>{valeur}</h2></div>')


def progression(df):
    out = ""
    for _, r in df.iterrows():
        c = COUL_RISK.get(r["Risk"], "#5e72e4")
        out += (f'<div style="margin-bottom:.8rem"><div style="display:flex;justify-content:space-between;'
                f'font-size:.85rem;color:#525f7f"><span>{html.escape(str(r["Name"])[:40])}</span>'
                f'<b>{r["score_global"]:.2f}</b></div><div class="barre">'
                f'<div style="width:{r["score_global"] * 100:.0f}%;background:{c}"></div></div></div>')
    return out


def barres(scan, choix=ORDRE):
    n = scan[scan["Gravité"].isin(choix)].groupby("Gravité").size().reset_index(name="Nombre")
    fig = px.bar(n, x="Gravité", y="Nombre", color="Gravité", template="plotly_white",
                 category_orders={"Gravité": ORDRE}, color_discrete_map=COULEURS)
    fig.update_layout(margin=dict(l=0, r=0, t=10, b=0), showlegend=False, height=300)
    return fig


# ---------- Application ----------
def application(user):
    scan, classement = charger()
    compte = scan["Gravité"].value_counts()
    st.session_state.setdefault("page", "Accueil")

    st.sidebar.markdown('<div class="logo">🛡️ Priorisation<br>des vulnérabilités</div>', unsafe_allow_html=True)
    for p, ic in ICONES.items():
        if user["role"] in PAGES[p]:
            actif = st.session_state["page"] == p
            if st.sidebar.button(f"{ic}  {p}", key=f"m_{p}", type="primary" if actif else "secondary"):
                st.session_state["page"] = p
                st.rerun()
    page = st.session_state["page"]
    st.sidebar.divider()
    st.sidebar.caption(f"Connecté : {user['nom']} ({user['role']})")
    if st.sidebar.button("🚪  Se déconnecter", key="deconnexion"):
        st.session_state.clear()
        st.rerun()

    st.markdown(f'<h3 class="titre">{page}</h3>', unsafe_allow_html=True)

    if page == "Accueil":
        valeurs = [("Total des vulnérabilités", len(scan))] + [
            (g + "s", int(compte.get(g, 0))) for g in ["Critique", "Haut", "Moyen"]]
        for col, (t, v), d in zip(st.columns(4), valeurs, DEGRADES):
            col.markdown(kpi(t, v, d), unsafe_allow_html=True)
        st.write("")
        g, d = st.columns([2, 1])
        with g.container(border=True):
            st.markdown("**Répartition par gravité**")
            tracer(barres(scan))
        with d.container(border=True):
            st.markdown("**Priorités du modèle (top 5)**")
            st.markdown(progression(classement.head(5)), unsafe_allow_html=True)
        with st.container(border=True):
            st.markdown("**Dernières vulnérabilités recensées**")
            tableau(scan.head(8))

    elif page == "Tableau de bord":
        choix = st.multiselect("Filtrer par gravité", ORDRE, default=ORDRE)
        g, d = st.columns(2)
        with g.container(border=True):
            st.markdown("**Nombre par gravité**")
            tracer(barres(scan, choix))
        with d.container(border=True):
            st.markdown("**Part de chaque gravité**")
            n = scan[scan["Gravité"].isin(choix)].groupby("Gravité").size().reset_index(name="Nombre")
            fig = px.pie(n, names="Gravité", values="Nombre", hole=0.55, color="Gravité",
                         color_discrete_map=COULEURS, template="plotly_white")
            fig.update_layout(margin=dict(l=0, r=0, t=10, b=0), height=300)
            tracer(fig)

    elif page == "Priorisation (ML)":
        st.caption("Score global = probabilité de rester non corrigée (Random Forest) × gravité. "
                   "Résultats préliminaires, modèle entraîné sur le scan du T2 2026.")
        k = st.slider("Nombre de vulnérabilités affichées", 5, 20, 10)
        top = classement.head(k)
        with st.container(border=True):
            fig = px.bar(top, x="score_global", y="Name", color="Risk", orientation="h",
                         color_discrete_map=COUL_RISK, template="plotly_white")
            fig.update_layout(yaxis=dict(autorange="reversed"), yaxis_title="", height=420,
                              margin=dict(l=0, r=0, t=10, b=0))
            tracer(fig)
        if user["role"] in ("RSSI", "Analyste"):
            with st.container(border=True):
                tableau(top)

    elif page == "Détail des vulnérabilités":
        choix = st.multiselect("Gravité", ORDRE, default=ORDRE)
        d = scan[scan["Gravité"].isin(choix)]
        with st.container(border=True):
            tableau(d)
        st.download_button("Télécharger (CSV)", d.to_csv(index=False).encode("utf-8-sig"),
                           "vulnerabilites.csv", "text/csv")

    elif page == "Assistant IA":
        st.caption(assistant.mode_actif() + ". Les réponses s'appuient sur les données du scan et sur une base documentaire.")
        historique = st.session_state.setdefault("chat", [])
        for m in historique:
            with st.chat_message(m["role"]):
                st.markdown(m["content"])
        question = st.chat_input("Posez une question sur les vulnérabilités...")
        if question:
            historique.append({"role": "user", "content": question})
            with st.chat_message("user"):
                st.markdown(question)
            with st.chat_message("assistant"):
                with st.spinner("Analyse en cours..."):
                    rep = assistant.repondre(question, user["role"], scan, classement)
                st.markdown(rep)
            historique.append({"role": "assistant", "content": rep})

    else:
        with st.container(border=True):
            st.write("Plateforme décisionnelle de suivi des vulnérabilités : scans Nessus, ETL Python, "
                     "entrepôt PostgreSQL, tableaux de bord Power BI et priorisation par Random Forest.")
            st.warning("Version de démonstration reposant sur des données anonymisées. Les résultats "
                       "du modèle sont préliminaires (échantillon de 557 vulnérabilités).")
            st.write("Profils : **Direction** (vue synthétique), **RSSI** et **Analyste** (accès au détail).")


st.markdown(CSS, unsafe_allow_html=True)
if "user" not in st.session_state:
    page_connexion()
else:
    application(st.session_state["user"])
