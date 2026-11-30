# EU AI Act (Verordnung (EU) 2024/1689) — Artikel 12 & 14 in CobwebLLM v3

*(Technische Architektur-Umsetzung, keine Rechtsberatung.)*

## Was v3 protokolliert (`audit_eu_ai_act_v3.jsonl`)
* **Prozess-Traces (`trace_id` → `parent_event_id` → `turn_index`):** Gruppiert zusammengehörige Agent-Schritte in der UI als zusammenhängenden Ablaufbaum.
* **Strikte DSGVO-Datenminimierung:** Gespeichert werden **niemals** Klartext-Geheimnisse oder API-Keys, sondern ausschließlich gefilterte/pseudonymisierte Payloads (`filtered_input`, `filtered_output`, `masked_arguments`) plus kryptografische Nachweis-Hashes (`input_sha256`, `system_prompt_sha256`).
* **Artikel 14 Human-in-the-Loop Tool-Gate:** Riskante Tool-Calls (z. B. rekursives Löschen, Exfiltration, Policy-Bypass oder hoher LLM-`risk_score`) pausieren den Stream bis zur Nutzerentscheidung in Element 2 und werden sauber als `human_approved` oder `human_rejected` dokumentiert.
* **Aufbewahrung & Manipulationsschutz:** Jeder Eintrag setzt `retention_until` (+6 Monate per Art. 19 / 26 Abs. 6) und verkettet `prev_hash` → `record_hash` per SHA-256.
