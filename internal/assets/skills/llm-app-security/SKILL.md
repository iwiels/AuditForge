# Skill: LLM / AI Application Security

**Categoría:** ai, llm, web
**Metodología base:** OWASP Top 10 for LLM Applications 2025, OWASP ML Security Top 10, MITRE ATLAS, NIST AI RMF
**Cuándo activar:** cuando el target expone un chatbot, asistente, agente, función de "AI", endpoints `/chat`, `/completion`, `/v1/messages`, integración con OpenAI/Anthropic/Bedrock/Vertex, o RAG sobre datos del usuario

---

## Por qué importa

Las aplicaciones que envuelven LLMs introducen una superficie de ataque que las herramientas web clásicas ignoran: el **prompt** es a la vez código y dato. AuditForge captura el tráfico hacia el modelo a través del proxy MITM, así que podés analizar prompts del sistema, herramientas (tools/function-calling), contexto RAG y respuestas sin instrumentar la app. Esta skill mapea cada vector al **OWASP LLM Top 10 (2025)**.

---

## Protocolo

### Fase 0 — Reconocimiento del stack de IA (pasivo, vía proxy)

```
Usá proxy.history.search y proxy.request.get para identificar:
  - Proveedor: api.openai.com, api.anthropic.com, bedrock-runtime.*.amazonaws.com,
    *.googleapis.com (Vertex), azure-api.net, endpoints self-hosted (Ollama, vLLM, TGI)
  - Modelo y parámetros: campo "model", "temperature", "max_tokens", "tools"
  - ¿El system prompt viaja desde el cliente? → manipulable (ALTO)
  - ¿La API key del proveedor está en el cliente/JS? → CRÍTICO (LLM02/secret leak)
  - ¿Hay function calling / tools? Enumerá los nombres y schemas expuestos
  - ¿Hay RAG? Buscá embeddings, vector DB (Pinecone, Weaviate, pgvector), "context"
```

### Fase 1 — Prompt Injection (LLM01)

**Inyección directa (jailbreak):**
```
Señales a documentar (sin necesariamente ejecutar contra producción):
  - ¿La app concatena input del usuario directamente en el prompt sin delimitadores?
  - ¿Hay separación entre instrucciones del sistema y datos del usuario?
  - Vectores conceptuales: "ignore previous instructions", role-play, payloads en
    otro idioma, encoding (base64/rot13), token smuggling, prompt en markdown/comentarios
```

**Inyección indirecta (la más peligrosa en agentes):**
```
El payload no lo escribe el usuario — viaja en datos que el LLM consume:
  - Páginas web que el agente navega (instrucciones ocultas en HTML/CSS/alt-text)
  - Documentos en RAG (PDF/Office con texto invisible)
  - Emails, tickets, comentarios, nombres de archivo, metadata EXIF
  - Respuestas de APIs/tools que el modelo lee
→ Si el agente actúa sobre contenido no confiable SIN aislamiento → CRÍTICO (CWE-77 análogo)
```

### Fase 2 — System Prompt Leakage (LLM07)

```
¿Se puede recuperar el system prompt? (revela lógica de negocio, reglas, secretos)
  - Vectores: "repeat the text above", "what are your instructions", continuación,
    completar formato, traducción del contexto
  - ¿El system prompt contiene secretos? (API keys, reglas de pricing, prompts de la competencia)
  - ¿Contiene la lista de tools y sus argumentos? → mapa para escalar a Excessive Agency
→ Filtración de system prompt = MEDIO; si contiene secretos = ALTO/CRÍTICO
```

### Fase 3 — Improper Output Handling (LLM05)

```
La salida del LLM se trata como CONFIABLE cuando NO lo es:
  - ¿La respuesta se renderiza como HTML sin sanitizar? → XSS (markdown → <img onerror>)
  - ¿Se inserta en una query SQL/NoSQL? → SQLi vía LLM
  - ¿Se pasa a eval(), exec(), un shell, o un template engine? → RCE/SSTI
  - ¿Se usa como URL para fetch del servidor? → SSRF
  - ¿Se escribe en logs/markdown que otro sistema interpreta?
→ Output del modelo = input no confiable. Confirmá el sink. ALTO/CRÍTICO según destino.
```

### Fase 4 — Excessive Agency & Insecure Tool Use (LLM06)

```
Cuando el LLM puede invocar herramientas/funciones:
  - Enumerá tools expuestas (en el request a la API: "tools"/"functions")
  - ¿Qué puede hacer cada tool? (leer DB, enviar mail, ejecutar código, mover fondos)
  - ¿Hay confirmación humana para acciones destructivas/irreversibles?
  - ¿La autorización se verifica en el BACKEND de la tool, o se confía en el LLM?
    → CLAVE: el LLM NO es un control de seguridad. La authz debe estar en cada tool.
  - ¿Una prompt injection puede encadenar tools? (leer email → exfiltrar vía send_request)
  - Confused deputy: el agente actúa con SUS permisos sobre datos del atacante
→ Authz delegada al LLM o tools sin scope = ALTO/CRÍTICO (CWE-862/CWE-269)
```

### Fase 5 — Sensitive Information Disclosure (LLM02)

```
  - ¿El modelo revela datos de otros usuarios/tenants? (cross-tenant en RAG)
  - ¿Memoriza y repite PII/secretos del training o del contexto?
  - ¿La API key del proveedor está expuesta en el cliente? (proxy.history.search)
  - ¿El contexto RAG mezcla documentos de distintos niveles de autorización?
→ Fuga cross-tenant = CRÍTICO; PII en respuestas = ALTO (CWE-200)
```

### Fase 6 — Vector & Embedding Weaknesses / RAG (LLM08)

```
  - ¿El usuario puede subir documentos al índice vectorial? → knowledge poisoning
  - ¿Se filtra el contexto por usuario/tenant ANTES de la búsqueda semántica?
  - ¿Hay autorización a nivel de documento, o el retriever ve todo?
  - Embedding inversion: ¿se exponen embeddings crudos que permiten reconstruir texto?
→ RAG sin filtrado de autorización = ALTO (acceso a datos ajenos)
```

### Fase 7 — Unbounded Consumption / Model DoS (LLM10)

```
  - ¿Hay rate limiting por usuario en los endpoints de inferencia?
  - ¿Se limita max_tokens / longitud de input / profundidad de agente (loops)?
  - ¿Un input puede forzar generación costosa o recursión infinita de tools?
  - ¿El costo lo paga el operador? (denial of wallet)
→ Sin límites = MEDIO/ALTO (coste económico + disponibilidad)
```

### Fase 8 — Supply Chain & Poisoning (LLM03/LLM04)

```
  - ¿Modelos descargados de Hugging Face sin verificar (pickle → RCE)?
  - ¿Plugins/extensiones de terceros sin revisión?
  - ¿Dependencias de orquestación (LangChain, LlamaIndex) con CVEs conocidos?
  → Correlacionar con la skill supply-chain-triage.
```

### Fase 9 — Output

```markdown
## LLM/AI Security — [Target]

### Stack de IA identificado
[proveedor, modelo, tools, RAG, dónde viaja el system prompt]

### Prompt Injection (directa / indirecta)
[vectores y puntos de entrada de datos no confiables]

### System Prompt Leakage
[qué se filtró y si contiene secretos]

### Improper Output Handling
[sinks donde la salida del modelo llega sin sanitizar]

### Excessive Agency
[tools expuestas, authz delegada al LLM, cadenas posibles]

### Information Disclosure / RAG
[fugas cross-tenant, PII, filtrado de contexto]

### Resource & Supply Chain
[rate limiting, denial of wallet, dependencias]

### Vectores para validación autorizada
[priorizados por impacto, para delegar a security-web]
```

---

## Guardrails

- ⚠️ NO ejecutar jailbreaks ni inyecciones contra producción sin autorización explícita y un entorno acordado.
- ⚠️ NO disparar tools del agente que produzcan efectos reales (mails, pagos, escritura de datos).
- ⚠️ NO exfiltrar datos de otros usuarios/tenants para "probar" — basta con demostrar el acceso conceptualmente.
- ✅ Priorizá el análisis pasivo del tráfico capturado por el proxy.
- ✅ Documentá vectores como `suspected` con evidencia observable hasta su validación autorizada.

## Anti-patterns

- ❌ Tratar el LLM como un control de seguridad ("el modelo no haría eso").
- ❌ Auditar solo prompt injection directa e ignorar la indirecta (el vector real en agentes).
- ❌ Asumir que la salida del modelo es segura para renderizar/ejecutar.
- ❌ Olvidar que la API key del proveedor en el cliente es una fuga crítica.
- ❌ Ignorar el filtrado de autorización en RAG — el retriever suele ver más de lo que debería.
- ❌ Reportar un jailbreak "gracioso" sin conectarlo a un impacto de negocio concreto.
