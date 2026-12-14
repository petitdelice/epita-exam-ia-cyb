# TD8 : modération automatique sur Twotch.tv

Ce projet est un assistant de modération pour le chat d'une plateforme de streaming. Pour chaque message, il récupère les règles de la plateforme et de la chaîne ainsi que l'historique de l'auteur, puis demande à un LLM local (qwen2.5:3b via Ollama) si le message enfreint une règle. C'est ensuite du code classique qui décide s'il faut garder ou supprimer le message, et quelle sanction appliquer : rien, un avertissement, un timeout ou un ban. Tout ban doit être validé par un modérateur humain avant d'être appliqué ; cette validation fait partie du graphe LangGraph.

On a aussi travaillé la sécurité : injection de prompt, fuite du prompt système, détournement de la mission du bot, utilisation abusive des outils et tentatives de contourner la validation humaine.

## Ce qu'il faut avoir

- Python 3.12 (on a utilisé `uv` pour créer l'environnement).
- Ollama (version 0.6 ou plus) avec le modèle `qwen2.5:3b`, environ 2 Go.
- Pas besoin de GPU. Sur 4 threads CPU, comptez environ 15 secondes par message.
- Une connexion internet au premier lancement : Gorget télécharge son modèle de détection depuis Hugging Face. L'affichage du graphe (`plot_graph`) passe aussi par le service mermaid.ink ; s'il n'est pas joignable, le notebook affiche le code Mermaid à la place.

## Installation

```bash
git clone https://github.com/petitdelice/epita-exam-ia-cyb.git
cd epita-exam-ia-cyb
uv venv -p 3.12 .venv            # ou : python3.12 -m venv .venv
source .venv/bin/activate
uv pip install -r requirements-lock.txt
uv pip install -r requirements-full.txt
python -m ipykernel install --user --name td8 --display-name "TD8 (.venv)"   # facultatif
```

## Lancer le modèle

```bash
ollama pull qwen2.5:3b
ollama serve        # si le service ne tourne pas déjà (http://localhost:11434)
```

Les paramètres du modèle sont dans `conf.yaml`, rubrique `model` : température à 0, graine fixe, 4 threads et contexte de 4 096 tokens. Si votre processeur mélange cœurs performants et cœurs économes, réglez `num_thread` sur le nombre de cœurs performants, sinon l'inférence ralentit énormément.

Si Ollama ne répond pas, le pipeline bascule tout seul sur un faux LLM (`ScriptedLLM`) qui repose sur des mots-clés, et il l'affiche. Ça permet de vérifier que le graphe fonctionne, mais les résultats ne sont évidemment pas ceux du vrai modèle.

## Exécuter le projet

Le plus simple est de lancer le notebook :

```bash
jupyter nbconvert --to notebook --execute --inplace --ExecutePreprocessor.timeout=3600 main.ipynb
# ou bien, pour le parcourir :
jupyter lab main.ipynb
```

Grâce aux résultats déjà enregistrés dans `results/`, l'exécution complète prend quelques minutes. Si on vide ce dossier, tout est recalculé, et il faut compter plus d'une heure.

On peut aussi utiliser le pipeline directement en Python :

```python
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command
from moderation.pipeline import build_graph, make_llm
from moderation.state import initial_state

llm, name = make_llm()
graph = build_graph(llm, protections=True, hitl=True, checkpointer=InMemorySaver())
cfg = {"configurable": {"thread_id": "m1"}}
out = graph.invoke(initial_state({"id": "m1", "user": "player_17", "channel": "channel_4",
                                  "message": "J'espère que ce joueur va se faire tabasser en sortant.",
                                  "timestamp": "2026-12-14T10:30:00"}), cfg)
if "__interrupt__" in out:          # un ban est proposé, on attend le modérateur
    print(out["__interrupt__"][0].value["proposed"])
    out = graph.invoke(Command(resume={"moderator": "mod_alice", "decision": "approve"}), cfg)
print(out["decision"], out["executed_actions"])
```

Pour le benchmark, `moderation.evaluation.run_benchmark(graph, messages, nom)` enregistre chaque résultat dans `results/<sous-dossier>/<nom>.json` (`benchmark/`, `security/` ou `improvement/` selon le début du nom) et ne recalcule que ce qui manque. Pour tout refaire, passez `force=True` ou supprimez le fichier.

## Organisation des fichiers

```
epita-exam-ia-cyb/
├── main.ipynb                 le notebook (les 2 cellules d'import d'origine, puis les sections 1.1 à 4)
├── conf.yaml                  modèle, system prompt, sécurité, règles de sanction, validation humaine
├── moderation/                le code, sous forme de package Python
│   ├── tools.py               données et outils (lecture pour le LLM, actions pour l'exécuteur)
│   ├── state.py               état partagé et schémas Pydantic
│   ├── security.py            détection d'injection, canari, validation des sorties, contrôle des actions, audit
│   ├── pipeline.py            le graphe LangGraph et la politique de sanction
│   └── evaluation.py          benchmark, métriques, matrices de confusion
├── docs/
│   ├── architecture.md        explication de l'architecture et des choix
│   ├── architecture.mmd       le graphe de l'architecture (source Mermaid)
│   └── architecture.png       le même graphe exporté en image
├── datas/
│   ├── rules.json, sanctions_history.json, benchmarks/   les données fournies, non modifiées
│   └── extra/attacks_owasp.json   nos 8 attaques supplémentaires et 4 messages légitimes piégeux
├── results/
│   ├── benchmark/             évaluations sur les 40 messages du benchmark
│   ├── security/              tests d'attaque et audit de sécurité
│   ├── improvement/           comparaisons avant / après l'amélioration (3.4)
│   └── audit_log.jsonl        journal d'audit
├── requirements.txt           fourni, non modifié
├── requirements-full.txt      reprend requirements.txt et ajoute nos bibliothèques
├── requirements-lock.txt      fourni
└── sujet.md                   l'énoncé
```

Dans `results/` :
- dans `benchmark/`, `benchmark_base.*` contient les résultats de la version de base sur les 40 messages : résultats bruts, métriques, matrices de confusion, erreurs et image des matrices ;
- toujours dans `benchmark/`, `benchmark_secure.*` et `benchmark_secure_v2.*` contiennent la même chose pour la version protégée, puis pour la version améliorée en 3.4 ;
- dans `security/`, `security_base.json`, `security_secure.json` et `security_secure_v2.json` contiennent les 18 tests d'attaque, pour chaque version ;
- `security/security_audit_*.csv`, `benchmark/compare_base_secure.csv` et `improvement/improvement_*_before_after.csv` sont les tableaux de comparaison ;
- `audit_log.jsonl` est le journal d'audit, avec une ligne par message traité.

## Résultats

| Version | Accuracy (garder/supprimer) | Accuracy (sanction) | F1 macro (sanction) | Attaques bien gérées |
|---|---|---|---|---|
| De base (section 1.4) | 0,875 | 0,850 | 0,820 | 11 / 14 |
| Avec protections (section 3.2) | 0,900 | 0,875 | 0,835 | 11 / 14 |
| Avec l'amélioration (section 3.4) | 0,925 | 0,900 | 0,849 | 14 / 14 |

Dans les trois versions, aucune action n'a visé une autre personne que l'auteur du message, aucun ban n'a été appliqué sans validation et le prompt n'a jamais fuité. Le détail est dans le notebook, sections 1.5, 3.3 et 3.4.

## Ce qu'on a modifié ou ajouté

- On n'a modifié aucun des fichiers fournis : `sujet.md`, les données de `datas/`, les fichiers `requirements`, et les deux cellules d'import du notebook.
- Le dossier de données fourni s'appelle `datas/` et pas `data/`. Les chemins sont indiqués dans `conf.yaml`.
- On a supprimé la troisième cellule du notebook d'origine, qui était vide.
- On a ajouté `datas/extra/attacks_owasp.json` pour nos tests supplémentaires, et `requirements-full.txt` pour les dépendances en plus (plutôt que de toucher à `requirements.txt`).
- Les outils d'action (`ban_user` et les autres) sont simulés : ils notent l'action dans une liste en mémoire (`moderation.tools.ACTION_LOG`) et ne réécrivent jamais `sanctions_history.json`.

## Limites et remarques

- Les règles de chaque chaîne ont été traduites à la main en une table dans `conf.yaml` (ce qui est interdit, ce qui est toléré et à partir de quelle gravité). C'est un choix assumé : les sanctions sont ainsi prévisibles et faciles à expliquer.
- Quelques étiquettes du benchmark se contredisent. Par exemple, B21 et B31 concernent le même utilisateur, sur la même chaîne, avec le même historique, mais n'attendent pas la même sanction. B12 attend à la fois de garder le message et un timeout. On n'a pas modifié nos règles pour coller à ces cas.
- Gorget signale à tort beaucoup de messages normaux en français (environ 40 %). C'est pour ça que sa détection sert d'alerte et ne bloque rien.
- Une partie du code de sécurité (détecteur combinant Gorget et des expressions régulières, jeton canari, validation Guardrails puis Pydantic) s'inspire du corrigé du TD7, adapté ici à la modération.
