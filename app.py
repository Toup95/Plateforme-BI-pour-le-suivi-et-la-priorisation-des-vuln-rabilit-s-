import streamlit as st
import pandas as pd
import plotly.express as px

st.set_page_config(page_title="Gestion des vulnérabilités", layout="wide")
st.title("Plateforme décisionnelle de gestion des vulnérabilités")

# ---------- Données du scan ----------
df = pd.read_csv("scan_t1_anonymise.csv")
df = df.dropna(subset=["VULNERABILITES / POTENTIELLES VULN"])

niveaux = {"C": "Critique", "H": "Haut", "M": "Moyen"}
df["severity"] = df["ID"].astype(str).str[0].map(niveaux).fillna("Faible")
ordre = ["Critique", "Haut", "Moyen", "Faible"]
couleurs = {"Critique": "#C00000", "Haut": "#ED7D31", "Moyen": "#FFC000", "Faible": "#70AD47"}

tab1, tab2 = st.tabs(["Vue d'ensemble", "Priorisation (Machine Learning)"])

# ---------- Onglet 1 ----------
with tab1:
    st.subheader("Indicateurs")
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total", len(df))
    c2.metric("Critiques", int((df["severity"] == "Critique").sum()))
    c3.metric("Hautes", int((df["severity"] == "Haut").sum()))
    c4.metric("Moyennes", int((df["severity"] == "Moyen").sum()))

    st.subheader("Répartition des vulnérabilités par sévérité")
    comptage = df.groupby("severity").size().reset_index(name="count")
    fig = px.bar(comptage, x="severity", y="count", color="severity",
                 category_orders={"severity": ordre}, color_discrete_map=couleurs)
    st.plotly_chart(fig, use_container_width=True)

    st.subheader("Liste des vulnérabilités")
    tableau = pd.DataFrame({
        "Référence": df["ID"],
        "Vulnérabilité": df["VULNERABILITES / POTENTIELLES VULN"],
        "Gravité": df["severity"],
    })
    st.dataframe(tableau, use_container_width=True)

# ---------- Onglet 2 ----------
with tab2:
    st.subheader("Vulnérabilités à traiter en priorité")
    st.caption("Score global = probabilité qu'une vulnérabilité reste non corrigée "
               "(Random Forest) pondérée par sa gravité Nessus. "
               "Modèle entraîné sur le scan du T2 2026.")
    try:
        cl = pd.read_csv("classement_priorisation.csv")
        top = cl.head(10)
        fig2 = px.bar(top, x="score_global", y="Name", color="Risk", orientation="h",
                      color_discrete_map={"Critical": "#C00000", "High": "#ED7D31", "Medium": "#FFC000"})
        fig2.update_layout(yaxis=dict(autorange="reversed"), yaxis_title="")
        st.plotly_chart(fig2, use_container_width=True)
        st.dataframe(top, use_container_width=True)
    except FileNotFoundError:
        st.warning("Le fichier classement_priorisation.csv est introuvable.")