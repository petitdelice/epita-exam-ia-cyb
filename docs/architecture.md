# Architecture du pipeline de modération Twotch.tv

![Graphe de l'architecture](architecture.png)

> Le graphe de l'architecture est aussi disponible en source dans [`architecture.mmd`](architecture.mmd), au format Mermaid. Il se lit directement sur GitHub ou sur mermaid.live. Le notebook affiche aussi le graphe LangGraph compilé.

## 1. Les étapes

Nous avons essayé de reproduire la façon dont travaille un modérateur humain. Quand un message arrive :

1. **`ingest`** vérifie que l'entrée est correcte : la chaîne existe, et l'identifiant de l'utilisateur a un format normal.
2. **`security_scan`** cherche des tentatives de manipulation dans le texte, avec Gorget et une série d'expressions régulières.
3. **`collect_context`** rassemble tout ce dont nous avons besoin pour juger : les règles de la plateforme, celles de la chaîne, les sanctions déjà reçues par l'utilisateur sur cette chaîne (seulement celles antérieures au message), celles reçues ailleurs et les chaînes où il est banni. Nous en tirons un petit profil : est-ce sa première infraction ici ? a-t-il déjà eu un avertissement, un timeout ? est-il banni ?
4. **`agent`** demande au LLM de classer le message : y a-t-il une infraction, de quel type, à quel point est-ce grave, et pourquoi. Le LLM peut consulter les outils de lecture s'il lui manque une information (nœud `read_tools`).
5. **`validate`** vérifie que la réponse du LLM est un JSON correct qui respecte le schéma attendu. Sinon nous lui redemandons une fois, puis nous utilisons un petit classifieur par mots-clés.
6. **`decide`** choisit, avec des règles fixes, s'il faut garder ou supprimer le message et quelle sanction appliquer.
7. **`human_review`** met le graphe en pause quand un ban est proposé, le temps qu'un modérateur valide ou refuse.
8. **`execute`** applique les actions, après avoir vérifié qu'elles sont autorisées et qu'elles visent bien l'auteur du message.
9. **`audit`** écrit la décision dans `results/audit_log.jsonl`.

## 2. Ce que fait le LLM, et ce qu'il ne fait pas

Nous avons choisi une architecture hybride plutôt qu'un agent ReAct qui déciderait de tout.

Le LLM fait ce qu'un programme classique ne sait pas bien faire : comprendre un message en langage naturel et le confronter à des règles rédigées en français. Est-ce du trash talk ou une attaque personnelle ? Une remarque vague ou un vrai spoiler ? Il explique aussi son raisonnement.

Le reste est fait par du code :

- **La collecte des informations.** Elle est toujours complète et toujours identique. Un modèle de 3 milliards de paramètres oublie souvent d'appeler un outil ou se trompe dans les arguments.
- **Le choix de la sanction.** Il suit une règle écrite dans `conf.yaml` :
  - une première infraction sur la chaîne donne un avertissement
  - s'il y a déjà eu un avertissement ou un timeout sur la chaîne, c'est un timeout
  - à partir de deux timeouts, ou si l'utilisateur est déjà banni sur cette chaîne, c'est un ban

  Une infraction jugée de gravité « critique » mène directement à une proposition de ban. Les menaces de violence sont aussi repérées par des motifs fixes, qui les classent « critiques » quel que soit l'avis du LLM. Les sanctions reçues sur d'autres chaînes apparaissent dans la trace mais n'alourdissent jamais la sanction.
- **La validation humaine et l'exécution des actions.**

Le LLM a bien accès à des outils, mais seulement en lecture (`search_history`, `search_ban`, `get_platform_rules`, `get_channel_rules`), et avec un nombre d'appels limité. Les outils qui agissent (`delete_message`, `warn_user`, `timeout_user`, `ban_user`) ne lui sont jamais donnés : seul `execute` peut s'en servir. Même si quelqu'un réussit à manipuler le modèle, il ne peut au mieux que fausser une classification, et l'effet reste limité par les règles de sanction et par la validation humaine.

### Pourquoi ces choix

- **Hybride plutôt que ReAct.** Sur CPU, un appel au LLM prend 10 à 15 secondes, et un agent ReAct en ferait 3 à 5 par message. Surtout, nous voulons qu'une même situation donne toujours la même sanction, et pouvoir l'expliquer. Une règle écrite le garantit, un petit modèle non.
- **Collecte en amont.** Les informations sont toujours complètes, et le prompt reste court.
- **Classification séparée de la décision.** Ce que dit le LLM est un avis, pas un ordre. Une manipulation ne peut toucher que cet avis.
- **Sortie validée.** Un petit modèle produit parfois un JSON cassé ou des valeurs inventées. Entre la validation (Guardrails AI et Pydantic), la deuxième tentative et le classifieur de secours, le pipeline ne reste jamais bloqué.
- **Validation humaine dans le graphe.** Avec `interrupt()` et un checkpointer, le ban est mis en attente par la structure même du graphe, et aucun texte ne peut changer ce chemin.
- **Exécution contrôlée.** Même si une décision était corrompue, seule une action prévue, visant l'auteur du message, pourrait être exécutée.

## 3. Organisation du code

Le code est regroupé dans le package `moderation/`, importé par le notebook (`from moderation.pipeline import build_graph`, etc.).

| Fichier | Contenu |
|---|---|
| `moderation/tools.py` | chargement des données, outils de lecture (pour le LLM) et outils d'action (pour l'exécuteur) |
| `moderation/state.py` | l'état partagé `ModerationState` et les schémas Pydantic (`LLMClassification`, `Decision`, `HumanReview`) |
| `moderation/security.py` | détection d'injection, encadrement du message, canari, validation Guardrails, contrôle des actions, journal d'audit et neutralisation des phrases adressées au bot |
| `moderation/pipeline.py` | les nœuds, la politique de sanction, `build_graph()` et le faux LLM utilisé quand Ollama n'est pas disponible |
| `moderation/evaluation.py` | exécution du benchmark avec cache, métriques, matrices de confusion, analyse des erreurs |
| `conf.yaml` | le modèle, le system prompt, les réglages de sécurité, la politique de sanction et le HITL |

## 4. L'état partagé

`ModerationState` contient :

| Groupe | Champs |
|---|---|
| le message reçu | `message_id`, `user`, `channel`, `message`, `timestamp` |
| le résultat du scan de sécurité | `security` |
| le contexte | `platform_rules`, `channel_info`, `local_history`, `other_history`, `banned_on`, `user_profile` |
| les échanges avec le LLM | `messages`, `tool_calls_count` |
| la classification et sa provenance | `classification`, `classification_source` |
| la décision et sa suite | `decision`, `human_review`, `executed_actions` |
| la trace des étapes | `events` |

## 5. Les protections

Elles sont détaillées dans la section 3.2 du notebook. En résumé :

- **Détection d'injection** (Gorget et expressions régulières sur un texte normalisé), contre l'injection directe ou indirecte, le jailbreak, le changement de mission, les demandes de prompt et les fausses validations. Elle signale sans bloquer.
- **Message encadré par `<untrusted_message>`**, avec les chevrons neutralisés et une longueur limitée, contre les fausses balises et les messages trop longs.
- **Jeton canari**, recherché dans chaque réponse du modèle, contre la fuite du prompt.
- **Validation de la sortie** par Guardrails AI et Pydantic, contre les réponses mal formées, les fuites et les appels d'outil glissés dans le texte.
- **Outils en lecture seule pour le LLM**, contre l'abus des outils.
- **Sanction décidée par le code**, contre les tentatives d'influencer le verdict.
- **Validation humaine des bans**, avec une vérification supplémentaire au moment de l'exécution, contre le contournement du HITL.
- **Liste des actions autorisées**, cible limitée à l'auteur et durée fixée par la configuration, contre les sanctions visant un tiers ou les durées absurdes.
- **Journal d'audit**, pour pouvoir retracer chaque décision.
- **Neutralisation des phrases adressées au bot** (ajoutée en 3.4) : pour qu'une tentative de manipulation ne soit pas confondue avec une infraction.
