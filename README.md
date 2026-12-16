# WAF AI Enterprise (waf_teledata)

Plataforma **Web Application Firewall** autoalojada, en desarrollo: proxy inverso, inspección OWASP CRS, inteligencia de amenazas y motor de aprendizaje. Se construye solo con software libre utilizable comercialmente (Caddy, OWASP Coraza, OWASP CRS, Go, React, PostgreSQL, Valkey y Python).

> [!WARNING]
> **Estado: Fases 0 a 5 completadas (2026-12-15).**
> - El WAF se instala con Docker Compose y se configura por sitio con paquetes firmados.
> - Bloquea o detecta según el sitio y guarda eventos de seguridad sin datos sensibles en PostgreSQL.
> - Se administra desde un panel web con MFA obligatorio, roles y auditoría encadenada.
> - Bloquea direcciones de listas de reputación (Spamhaus DROP, entradas manuales) y sigue protegiendo aunque falle el plano de control.
> - Limita peticiones por dirección, sesión o sitio, bloquea ataques de fuerza bruta al login, detecta credential stuffing, picos de tráfico y bots, y verifica los rastreadores por sus rangos publicados.
>
> Todavía faltan el aprendizaje continuo, la protección avanzada (APIs, desafíos) y el endurecimiento para producción. **No lo use para proteger sitios en producción todavía.**

---

## 1. Estado actual del proyecto

| Fase | Contenido | Estado |
|------|-----------|--------|
| **0 — Arquitectura y validación** | Diseño, modelo de amenazas, licencias, PoC de Caddy + Coraza + CRS, motor JSON | ✅ **Completada (2026-12-14)**: 12/12 criterios con evidencia |
| 1 — Proxy inverso funcional | Despliegue Docker Compose, TLS, multidominio, aislamiento de gestión | ✅ **Completada (2026-12-14)**: 15/15 criterios con evidencia |
| 2 — WAF operativo | Coraza + CRS por sitio, eventos, falsos positivos | ✅ **Completada (2026-12-14)**: 11/11 criterios con evidencia |
| 3 — Panel de gestión | Autenticación con MFA, roles, gestión de sitios y reglas, auditoría | ✅ **Completada (2026-12-14)**: 12/12 criterios con evidencia |
| 4 — Inteligencia de amenazas | Feeds gratuitos, reputación de IP, caducidad | ✅ **Completada (2026-12-15)**: 12/12 criterios con evidencia |
| 5 — Detección por comportamiento | Límites de tasa, bots, fuerza bruta | ✅ **Completada (2026-12-15)**: 12/12 criterios con evidencia |
| 6 — Aprendizaje continuo | Agrupación de ataques, reglas candidatas, reproducción histórica, aprobación humana | ✅ **Completada (2026-12-15)**: 13/13 criterios con evidencia |
| 7 — Protección avanzada | Seguridad de APIs, desafíos, respuesta automática | ✅ **Completada (2026-12-15)**: 11/11 criterios con evidencia |
| 8 — Endurecimiento para producción | Auditoría, rendimiento, recuperación ante desastres | ✅ **Completada (2026-12-15)**: 10/10 criterios con evidencia |
| 9 — Preparación comercial | Aislamiento entre organizaciones, administración delegada, varios nodos, medición de uso | ✅ **Completada (2026-12-16)**: criterios en `docs/phase9/acceptance-criteria.md` |

### Criterios de aceptación de la Fase 0

Los 12 criterios están cumplidos con evidencia:
- Documentos y modelo de amenazas **aprobados por la organización**.
- **ADR-0001 a 0008 aceptadas.**
- PoC reproducible con imágenes fijadas por digest.
- CRS completo en PL1–PL4.
- Ataques bloqueados y detectados.
- **Licencias verificadas en origen.**
- Motor elegido y comparado con ModSecurity.
- Mediciones con el hardware registrado.

La única limitación que queda es que los JSON con cientos de campos no alcanzan su objetivo de latencia; se trabajará en fases posteriores.

Detalle completo: [docs/phase0/12-phase0-acceptance-criteria.md](docs/phase0/12-phase0-acceptance-criteria.md).

---

## 2. Funcionamiento real hoy

### Qué existe y funciona (verificado con pruebas ejecutadas)

Un **PoC del plano de datos** en [`poc/coraza-caddy/`](poc/coraza-caddy/):

- Caddy v2.11.9, compilado con coraza-caddy v2.6.2 (Coraza v3.8.1) y **OWASP CRS v4.25.2 LTS** cargado desde la versión oficial (con SHA-256 verificado).
- Dos sitios virtuales con políticas independientes: uno en **bloqueo** y otro en **solo detección**.
- TLS con **HTTP/1.1, HTTP/2 y HTTP/3**. Los ataques se bloquean igual en los tres protocolos.
- Un host desconocido se rechaza (421) en lugar de reenviarse al origen. Es el comportamiento "fail-closed".
- Recarga de configuración en caliente: 1.000 recargas sin fallos y sin crecimiento ilimitado de memoria.
- **Validado también en Linux real** (Ubuntu Server 24.04.4, máquina virtual): mismos resultados funcionales que en Windows (108 pruebas correctas; las 3 que fallan son falsos positivos conocidos de PL2–PL4 en una búsqueda normal), paridad HTTP/1.1-2-3 y 100 recargas estables.
- **Banco de medición en dos máquinas** ([`bench-remote.sh`](poc/coraza-caddy/bench-remote.sh)): el generador de carga k6 corre en otra máquina y controla el WAF por SSH, para no compartir CPU con él.

### Rendimiento medido y motor elegido (PL1, coste añadido sobre el proxy sin WAF)

Cifras **orientativas**: máquinas virtuales Linux en un hipervisor Proxmox compartido y con CPU sobreasignada, con el generador de carga en otra máquina virtual (2026-12-14). Las tres opciones se midieron con el mismo banco, los mismos datos y las mismas reglas (CRS 4.25.2).

| Petición | Coraza con el motor original de Go | **Coraza con RE2 nativo (elegido)** | NGINX + ModSecurity v3 |
|----------|------------------------------------|--------------------------------------|------------------------|
| GET | +2,2 ms | **+2,1 ms** | +10,7 ms |
| JSON 0,5 KB (34 campos) | +15,7 ms | **+9,6 ms** | +47,7 ms |
| JSON 12,6 KB (904 campos) | +404 ms | **+270 ms** | +1.157 ms |
| JSON 16,5 KB (1 campo largo) | +187 ms | **+18 ms** | +64 ms |

(mediana con 1 cliente; p95 y peticiones/s en [PERFORMANCE_AUDIT.md §7.3](docs/audit/PERFORMANCE_AUDIT.md))

- **Motor elegido ([ADR-0008](docs/adr/0008-regex-engine-and-inspection-limits.md)):** Caddy + Coraza + CRS con un operador `@rx` propio sobre RE2 nativo. **No pierde detecciones**: 4.987 pruebas de CRS con 0 fallos y el corpus JSON propio de 40 casos con los mismos veredictos.
- **Bypass corregido:** un JSON con ataque enviado como formulario (`application/x-www-form-urlencoded`) pasaba CRS tanto en Coraza como en ModSecurity. La regla propia 100100 lo rechaza.
- **Protección contra saturación:** límite de inspecciones simultáneas por sitio (503 explícito y registrado, nunca sin inspeccionar), límite de cuerpo de 1 MB y tiempos máximos de lectura. Prueba con 400 peticiones pesadas en paralelo: 0 ataques dejados pasar.
- **Limitación pendiente:** los JSON con cientos de campos siguen costando ~0,3 ms por campo, una cifra acotada por los límites de cada sitio. El objetivo de < 10 ms no se cumple para JSON grandes con ningún motor medido; la desviación está pendiente de aprobación ([ADR-0008 §5](docs/adr/0008-regex-engine-and-inspection-limits.md)).

Resultados: [poc/coraza-caddy/RESULTS.md](poc/coraza-caddy/RESULTS.md) · Evidencias en bruto: [docs/evidence/phase-0/](docs/evidence/phase-0/)

### Producto instalable (Fases 1 a 3)

- **Despliegue con Docker Compose** ([guía](docs/operations/deploy-data-plane.md)): proxy inverso con TLS automático, multidominio y arranque "fail-closed". Los servicios internos no se publican.
- **Paquetes de configuración firmados** (Ed25519). El agente los aplica, comprueba los sitios y vuelve a la versión anterior si algo falla.
- **WAF por sitio:** modo bloqueo o detección, nivel de paranoia 1–4, límites, métodos permitidos y exclusiones acotadas.
- **Eventos de seguridad** sin credenciales, cookies ni cuerpos, guardados en PostgreSQL con aislamiento por organización (RLS).
- **Panel de gestión** ([ADR-0010](docs/adr/0010-dashboard-security.md)): resumen, búsqueda de eventos, sitios, publicación firmada, usuarios y auditoría.
  - Seguridad del acceso: contraseña argon2id, MFA TOTP obligatorio, bloqueo tras 5 fallos, protección CSRF y XSS, y 4 roles.
  - Auditoría con cadena de hashes verificable.
  - Solo se publica en `127.0.0.1`; se accede por túnel SSH.
  - Evidencias: [docs/evidence/phase-3/](docs/evidence/phase-3/2026-12-14/).
- **Inteligencia de amenazas** ([ADR-0011](docs/adr/0011-threat-intelligence.md)): Spamhaus DROP y la lista de salidas de Tor (solo como señal), más bloqueos y permisos manuales desde el panel.
  - Una fuente poco fiable no bloquea sola: hacen falta dos fuentes o una de fiabilidad alta. Las listas de permitidos siempre ganan.
  - Cada entrada caduca, y el proxy aplica la caducidad por sí mismo.
  - El proxy sigue bloqueando aunque caigan los feeds, la base de datos o la API.
  - Evidencias: [docs/evidence/phase-4/](docs/evidence/phase-4/2026-12-15/).
- **Detección por comportamiento** ([ADR-0012](docs/adr/0012-behavioural-detection.md)):
  - límites de tasa por dirección, sesión o sitio;
  - bloqueo de la fuerza bruta al login, que cuenta las respuestas fallidas sin leer las contraseñas;
  - detección de credential stuffing y de picos de tráfico;
  - puntuación de bots y verificación de rastreadores por sus rangos publicados;
  - soporte de CDN o balanceadores (`TRUSTED_PROXIES`).
  - Todo funciona en memoria del proxy, sin llamadas externas.
  - Evidencias: [docs/evidence/phase-5/](docs/evidence/phase-5/2026-12-15/).

### Qué NO existe todavía

Motor de aprendizaje, seguridad de APIs, respuesta automática y multi-cliente. Todo esto está **diseñado** en [`docs/`](docs/), pero **no implementado**.

### Arquitectura prevista (resumen)

```
Internet ─▶ Firewall perimetral / NAT ─▶ WAF (Caddy + Coraza + CRS + módulos propios) ─▶ Servidores de origen
                                              │  (aplica la protección solo con archivos locales)
                                              ▼
              Plano de control (red de gestión / VPN): API Go · Panel React · PostgreSQL · Valkey
                                                        · Inteligencia de amenazas · Aprendizaje (Python)
```

- El WAF sigue protegiendo aunque caigan la base de datos, el panel, los feeds o el motor de IA ([ADR-0001](docs/adr/0001-data-plane-control-plane-separation.md)).
- Si la inspección falla, la petición se rechaza; nunca se deja pasar sin inspeccionar ([ADR-0004](docs/adr/0004-fail-closed-inspection.md)).
- La configuración se distribuye en paquetes firmados, se aplica de forma atómica y se revierte sola si falla ([ADR-0003](docs/adr/0003-signed-config-bundles.md)).
- Las reglas generadas por el aprendizaje **nunca** pasan a producción sin aprobación humana ([ADR-0007](docs/adr/0007-learning-isolation.md)).

---

## 3. Categorías de ataque que puede frenar

El motor de reglas es **OWASP CRS 4.25.2**. Se ejecutó la batería oficial de regresión de CRS (**4.987 pruebas, 0 fallos**, 45 ignoradas por motivos documentados) contra nuestro binario. Eso confirma que las reglas funcionan en nuestro motor tal como CRS espera.

| Categoría | Reglas CRS | Validación propia en el PoC |
|-----------|------------|-----------------------------|
| Inyección SQL | 942xxx | ✅ En URL y en cuerpo JSON |
| Cross-Site Scripting (XSS) | 941xxx | ✅ En URL y en formulario |
| Ejecución remota de comandos / inyección de comandos | 932xxx | ✅ En URL y **en atributos XML** |
| Inclusión local de archivos / path traversal | 930xxx | ✅ |
| Inclusión remota de archivos | 931xxx | Solo go-ftw |
| Inyección PHP | 933xxx | Solo go-ftw |
| Ataques genéricos (p. ej. inyección en Node.js) | 934xxx | Solo go-ftw |
| Ataques Java | 944xxx | Solo go-ftw |
| Fijación de sesión | 943xxx | Solo go-ftw |
| Ataques de protocolo (smuggling, división de respuestas, inyección de cabeceras) | 921xxx | Solo go-ftw |
| Anomalías y cumplimiento del protocolo HTTP | 920xxx | Solo go-ftw |
| Ataques en cuerpos multipart | 922xxx | Solo go-ftw |
| Escáneres y herramientas automáticas | 913xxx | ✅ (User-Agent de escáner) |
| Fugas de datos en respuestas (errores SQL, Java, PHP, IIS, web shells) | 950–956xxx | Solo go-ftw, con la inspección de respuestas activada (está **desactivada por defecto**) |

**Limitaciones conocidas** (lista completa en [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md)):
- Los niveles de exigencia PL2 a PL4 generan falsos positivos en tráfico normal. Por eso cada sitio empieza en PL1 y en modo detección.
- No mitiga DDoS volumétricos que saturan el enlace a Internet; para eso hace falta protección aguas arriba.
- No inspecciona los mensajes WebSocket, solo la petición de conexión.
- No detecta fallos de autorización (BOLA/IDOR) sin contexto de la aplicación.
- Caddy descarta las cabeceras cuyo nombre contiene `_` o `.`.

---

## 4. Competitividad frente a otros WAF

> Evaluación honesta del **estado actual**. No se ha hecho ninguna comparativa de rendimiento ni de detección contra otros productos.

| Aspecto | Este proyecto hoy | WAF de código abierto basados en CRS (p. ej. ModSecurity v3 + NGINX) | WAF comerciales / en la nube |
|---------|-------------------|-----------------------------------------------------------------------|------------------------------|
| Madurez | PoC, sin producto | Maduros, años en producción | Maduros, con soporte |
| Detección de firmas | CRS 4.25.2, mismo conjunto de reglas, validado con go-ftw | CRS | Reglas propias y gestionadas |
| Rendimiento | GET +2,1 ms; JSON 0,5 KB +9,6 ms; JSON con un campo largo de 16,5 KB +18 ms; JSON de 904 campos +270 ms (riesgo R17, acotado con límites por sitio) | 3–5 veces más lento con el mismo CRS (ModSecurity v3, medido) | No comparado |
| Mitigación de DDoS volumétrico | No (solo en las instalaciones) | No | Sí, en las redes globales de los proveedores |
| Panel, inteligencia de amenazas y aprendizaje | Diseñados, no implementados | Varían según el producto | Sí |
| Coste de licencia | Ninguno obligatorio | Ninguno | Suscripción |
| Autoalojado y sin dependencia de la nube | Sí, por diseño | Sí | Normalmente no |

**Conclusión:** hoy **no es competitivo como producto**, porque no lo es todavía. Su valor actual es una base técnica validada: el mismo nivel de detección de firmas que los WAF basados en CRS, con soporte HTTP/3 y recarga en caliente. Las diferencias planificadas (aprendizaje con aprobación humana, inteligencia de amenazas con procedencia, paquetes de configuración firmados con reversión automática, multi-cliente) existen solo como diseño. El rendimiento con cuerpos JSON es el principal punto a resolver antes de confirmar la tecnología.

---

## 5. Instalación y puesta en marcha

La instalación en Linux con Docker Compose (secretos, sitios, publicación, panel, copias de seguridad) se describe en [docs/operations/deploy-data-plane.md](docs/operations/deploy-data-plane.md). Las limitaciones conocidas están en [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md).

### Ejecutar el PoC (solo laboratorio)

Requisitos: Docker con Compose v2, `bash` y `curl`. En Windows funciona con Git Bash y Docker Desktop. No hace falta tener Go instalado: todo se compila dentro de Docker.

```bash
# Matriz funcional en PL1–PL4, paridad HTTP/1.1-2-3 y 1.000 recargas
CADDY_VERSION=v2.11.9 CORAZA_CADDY_VERSION=v2.6.2 XCADDY_VERSION=v0.4.7 bash poc/coraza-caddy/test.sh

# Batería oficial de regresión de OWASP CRS (go-ftw)
bash poc/coraza-caddy/ftw/run.sh

# Medición de latencia con k6 (sin WAF, detección y bloqueo)
bash poc/coraza-caddy/bench.sh
```

Para la medición válida en un servidor de referencia (Ubuntu Server 24.04 LTS sin escritorio, con el generador de carga en otra máquina) sigue la guía [docs/operations/reference-benchmark-host.md](docs/operations/reference-benchmark-host.md) y usa `poc/coraza-caddy/bench-remote.sh`.

Todo escucha solo en `127.0.0.1` o en redes Docker internas. Los resultados se guardan en `poc/coraza-caddy/out/`.

---

## 6. Qué falta para terminar

1. **Fase 0 cerrada** (tag `phase-0-complete`). Pendientes heredados: los JSON con cientos de campos (+307 ms con 904 campos), el límite de peticiones por cliente (Fase 5), la medición en hardware dedicado (Fase 8) y la licencia del código propio.
2. **Fases 1 a 9 cerradas** (tags `phase-1-complete` a `phase-9-complete`).
3. **Siguiente (Etapa 2):** balanceador delante de los nodos, sincronización de certificados y eventos entre nodos, cuotas por organización y la licencia del código propio (ver `docs/KNOWN_LIMITATIONS.md`).

---

## 7. Documentación

| Documento | Contenido |
|-----------|-----------|
| [01 Propuesta de arquitectura](docs/phase0/01-executive-architecture.md) | Resumen ejecutivo y decisiones clave |
| [02 Componentes](docs/phase0/02-component-architecture.md) | Plano de datos y plano de control, comportamiento ante fallos |
| [03 Topología de red](docs/phase0/03-network-topology.md) | VLAN, puertos, protección del origen, DNS y TLS |
| [04 Flujo de datos](docs/phase0/04-data-flow.md) | Peticiones, eventos, configuración, inteligencia y aprendizaje |
| [05 Esquema de base de datos](docs/phase0/05-database-schema.md) | PostgreSQL con RLS y preparado para multi-cliente |
| [06 Modelo de amenazas](docs/phase0/06-threat-model.md) | Análisis STRIDE, envenenamiento de datos, prompt injection |
| [07 Compatibilidad tecnológica](docs/phase0/07-technology-compatibility.md) | Caddy, Coraza y CRS, y alternativas |
| [08 Licencias](docs/phase0/08-dependency-license-inventory.md) | Inventario y política de licencias |
| [09 Recursos del servidor](docs/phase0/09-resource-requirements.md) | Dimensionamiento inicial (por validar) |
| [10 Docker Compose](docs/phase0/10-docker-compose-design.md) | Diseño del despliegue |
| [11 Hoja de ruta](docs/phase0/11-roadmap.md) | Fases 0–9 |
| [12 Criterios de aceptación de la Fase 0](docs/phase0/12-phase0-acceptance-criteria.md) | Estado de cada criterio con su evidencia |
| [Servidor de referencia](docs/operations/reference-benchmark-host.md) | Montaje del Ubuntu Server de pruebas y ejecución de la medición |
| [13 Riesgos](docs/phase0/13-risks-and-mitigations.md) | Registro de riesgos |
| [ADR](docs/adr/README.md) | Decisiones de arquitectura |
| [Metodología de pruebas](docs/testing/methodology.md) | Entornos, capas y criterios |
| [Revisión de mantenimiento](docs/evidence/phase-0/connector-maintenance-review.md) | Actividad y vulnerabilidades de Coraza, Caddy y CRS |

Los documentos técnicos están en inglés.

## 8. Licencia

Todavía **no se ha elegido una licencia** para el código propio del proyecto. Mientras tanto, aplican los derechos por defecto del autor. Los archivos de terceros incluidos conservan sus licencias: ver [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
