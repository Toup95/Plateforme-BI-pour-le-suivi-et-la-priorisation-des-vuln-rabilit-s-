import requests
import streamlit as st
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

BASE = [
    ("PCI DSS v4.0, exigence 6.3.3", "Les correctifs de sécurité critiques ou élevés doivent être installés dans le mois suivant leur publication."),
    ("PCI DSS v4.0, exigence 11.3.1", "Des analyses de vulnérabilités internes sont réalisées au moins tous les trois mois ; les vulnérabilités critiques et élevées sont corrigées puis ré-analysées."),
    ("CVSS v3.1", "Échelle qualitative : Faible 0,1 à 3,9 ; Moyen 4,0 à 6,9 ; Haut 7,0 à 8,9 ; Critique 9,0 à 10. Le CVSS mesure la gravité technique, pas la probabilité d'exploitation ni l'importance de l'actif."),
    ("Bonne pratique : fin de vie", "Un logiciel en fin de support ne reçoit plus de correctifs : le remplacer ou le migrer vers une version supportée est la seule correction durable."),
    ("Bonne pratique : navigateurs et Office", "Mettre à jour vers la dernière version stable, activer les mises à jour automatiques et supprimer les versions non supportées."),
    ("Bonne pratique : SSL/TLS", "Désactiver TLS 1.0 et 1.1 et les suites de chiffrement faibles comme RC4 ; utiliser TLS 1.2 ou supérieur avec des certificats signés par une autorité de confiance."),
    ("Bonne pratique : correctifs Windows", "Installer les mises à jour cumulatives via la gestion des correctifs, redémarrer si nécessaire, puis vérifier par un nouveau scan."),
    ("Méthode du projet", "Le score global combine la probabilité qu'une vulnérabilité reste non corrigée (Random Forest, F1 de 0,64 contre 0,31 pour le niveau de risque seul) et sa gravité. Résultats préliminaires sur 557 vulnérabilités."),
]

SYSTEME = ("Tu es un assistant d'aide à la décision pour la gestion des vulnérabilités dans une institution bancaire. "
           "Réponds en français, uniquement à partir du contexte fourni (données et documents). "
           "Si l'information manque, dis-le. Cite les sources entre crochets. "
           "Profil de l'utilisateur : {role}. Pour la Direction, reste synthétique et orienté décision.")


FR = ["le","la","les","un","une","des","de","du","et","en","est","sont","que","qui","quel","quelle","quelles","quels","pour","par","sur","dans","au","aux","ce","ces","comment","pourquoi","a","il","elle","ou","ne","pas","plus","avec"]


@st.cache_resource
def _index():
    vec = TfidfVectorizer(sublinear_tf=True, strip_accents="unicode", stop_words=FR)
    return vec, vec.fit_transform([t for _, t in BASE])


def recuperer(question, k=3):
    vec, m = _index()
    s = cosine_similarity(vec.transform([question]), m)[0]
    return [BASE[i] for i in s.argsort()[::-1][:k] if s[i] > 0.12]


def outils(question, scan, classement):
    q, sorties = question.lower(), []
    if any(w in q for w in ("combien", "nombre", "total", "répartition", "repartition", "gravité")):
        c = scan["Gravité"].value_counts()
        sorties.append("Répartition du scan : " + ", ".join(f"{g} {int(n)}" for g, n in c.items()) + f" ; total {len(scan)}.")
    if any(w in q for w in ("priorit", "urgent", "critique", "traiter", "premier", "top")):
        sorties.append("Classement de priorité (score global) : " + " ; ".join(
            f"{r.Name} ({r.Risk}, score {r.score_global:.2f})" for r in classement.head(5).itertuples()))
    return sorties


def _cfg():
    try:
        return dict(st.secrets["llm"])
    except Exception:
        return None


def mode_actif():
    cfg = _cfg()
    return f"Mode : LLM + RAG ({cfg['model']})" if cfg else "Mode : sans LLM (extraction directe des sources)"


def appeler_llm(cfg, system, texte):
    r = requests.post(cfg["base_url"].rstrip("/") + "/chat/completions",
                      headers={"Authorization": "Bearer " + cfg["api_key"]},
                      json={"model": cfg["model"], "temperature": 0.2,
                            "messages": [{"role": "system", "content": system}, {"role": "user", "content": texte}]},
                      timeout=45)
    r.raise_for_status()
    return r.json()["choices"][0]["message"]["content"]


def repondre(question, role, scan, classement):
    faits, docs = outils(question, scan, classement), recuperer(question)
    if not faits and not docs:
        return "Je n'ai trouvé aucune information pertinente dans les données ni dans la base documentaire."
    contexte = "\n".join(["DONNÉES :"] + faits + ["DOCUMENTS :"] + [f"[{s}] {t}" for s, t in docs])
    sources = "\n\nSources : " + ", ".join(([s for s, _ in docs]) + (["données du scan"] if faits else []))
    cfg = _cfg()
    if cfg:
        try:
            return appeler_llm(cfg, SYSTEME.format(role=role), f"Question : {question}\n\n{contexte}") + sources
        except Exception:
            pass
    return "\n\n".join(faits + [f"{t} [{s}]" for s, t in docs]) + sources
