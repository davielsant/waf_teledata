# WAF AI Enterprise (waf_teledata)

Plataforma **Web Application Firewall** autoalojada, en desarrollo: proxy inverso, inspección OWASP CRS, inteligencia de amenazas y motor de aprendizaje. Se construye solo con software libre utilizable comercialmente (Caddy, OWASP Coraza, OWASP CRS, Go, React, PostgreSQL, Valkey y Python).

> [!WARNING]
> **Estado: Fase 0 (arquitectura y validación técnica). Todavía NO es un producto instalable.**
> Este repositorio contiene el diseño completo, las decisiones de arquitectura y una prueba de concepto (PoC) del motor WAF validada con pruebas reales. **No lo use para proteger sitios en producción.** No existen todavía el panel de administración, la inteligencia de amenazas, la detección por comportamiento ni el motor de aprendizaje.

---

## 1. Estado actual del proyecto

| Fase | Contenido | Estado |
|------|-----------|--------|
| **0 — Arquitectura y validación** | Diseño, modelo de amenazas, licencias, PoC de Caddy + Coraza + CRS | **En curso, casi terminada** |
| 1 — Proxy inverso funcional | Despliegue Docker Compose, TLS, multidominio, aislamiento de gestión | No iniciada |
| 2 — WAF operativo | Coraza + CRS por sitio, eventos, falsos positivos | No iniciada (validada técnicamente en el PoC) |
| 3 — Panel de gestión | Autenticación con MFA, roles, gestión de sitios y reglas, auditoría | No iniciada |
| 4 — Inteligencia de amenazas | Feeds gratuitos, reputación de IP, caducidad | No iniciada |
| 5 — Detección por comportamiento | Límites de tasa, bots, fuerza bruta | No iniciada |
| 6 — Aprendizaje continuo | Agrupación de ataques, reglas candidatas, reproducción histórica, aprobación humana | No iniciada |
| 7 — Protección avanzada | Seguridad de APIs, desafíos, respuesta automática | No iniciada |
| 8 — Endurecimiento para producción | Auditoría, rendimiento, recuperación ante desastres | No iniciada |
| 9 — Preparación multi-cliente | Aislamiento entre organizaciones, varios nodos | No iniciada |

### Criterios de aceptación de la Fase 0

| Criterio | Estado |
|----------|--------|
| Documentos de arquitectura, red, flujo de datos y esquema de BD | ✅ Redactados, **pendientes de revisión por la organización** |
| Modelo de amenazas y decisiones de arquitectura (ADR) | ✅ Redactados (ADR-0002 pendiente) |
| PoC compilado de forma reproducible con versiones fijadas | ✅ |
| CRS completo en PL1–PL4, sitios independientes en detección y bloqueo | ✅ |
| Ataques bloqueados en modo bloqueo y registrados en modo detección | ✅ |
| Verificación de licencias contra cada fuente oficial | ❌ Pendiente |
| Revisión de mantenimiento del conector Coraza–Caddy | ✅ |
| Medición de latencia en hardware Linux de referencia | ⚠️ Medida en el equipo de desarrollo y en máquinas virtuales Linux de un hipervisor compartido (cifras orientativas). Falta un servidor con núcleos dedicados |
| Respuestas de la organización (certificados, VPN, SIEM) | ❌ Pendiente |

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

### Rendimiento medido (sin WAF frente a WAF en bloqueo, PL1, 1 cliente)

Cifras **orientativas**: máquinas virtuales Linux en un hipervisor Proxmox compartido y con CPU sobreasignada, generador de carga en otra máquina virtual (2026-12-11). No son cifras de referencia.

| Petición | p95 sin WAF | p95 con WAF | Coste añadido (objetivo: < 10 ms) | Peticiones/s con 4 vCPU |
|----------|-------------|-------------|-----------------------------------|--------------------------|
| GET | 0,63 ms | 3,19 ms | +2,6 ms ✅ | ~1.600 |
| JSON 0,5 KB (34 campos) | 0,69 ms | 18,0 ms | +17 ms ❌ | ~230 |
| JSON 12,6 KB (904 campos) | 0,84 ms | 460 ms | +460 ms ❌ | ~9 |
| JSON 16,5 KB (1 campo largo) | 0,97 ms | 217 ms | +216 ms ❌ | ~20 |

- El coste por petición coincide (±20 %) con el del equipo de desarrollo: **la lentitud con JSON está en el motor y las reglas**, no en el entorno de pruebas.
- Cada petición ocupa un núcleo completo mientras se inspecciona; PL4 reduce el rendimiento a la mitad y bloquea JSON legítimo.
- Sin WAF, el mismo proxy atiende entre 6.000 y 10.000 peticiones/s.

Detalle: [RESULTS.md §4.4](poc/coraza-caddy/RESULTS.md) · Datos en bruto: [docs/evidence/phase-0/reference-benchmark/](docs/evidence/phase-0/reference-benchmark/2026-12-11-proxmox-shared/hypervisor.md)

Resultados: [poc/coraza-caddy/RESULTS.md](poc/coraza-caddy/RESULTS.md) · Evidencias en bruto: [docs/evidence/phase-0/](docs/evidence/phase-0/)

### Qué NO existe todavía

Panel de administración, API de gestión, base de datos, despliegue con Docker Compose de producción, distribución firmada de configuración, eventos estructurados y SIEM, límites de tasa, detección de bots, inteligencia de amenazas, detección por comportamiento, motor de aprendizaje, seguridad de APIs, respuesta automática y multi-cliente. Todo esto está **diseñado** en [`docs/`](docs/), pero **no implementado**.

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
| Rendimiento | **Por debajo de lo esperado**, en el equipo de desarrollo y en Linux: +2,6 ms (p95) por GET, **+17 ms por un JSON de 0,5 KB y +216 a +460 ms por un JSON de 12–16 KB**; ~230 peticiones JSON/s con 4 vCPU (riesgo R17) | No comparado | No comparado |
| Mitigación de DDoS volumétrico | No (solo en las instalaciones) | No | Sí, en las redes globales de los proveedores |
| Panel, inteligencia de amenazas y aprendizaje | Diseñados, no implementados | Varían según el producto | Sí |
| Coste de licencia | Ninguno obligatorio | Ninguno | Suscripción |
| Autoalojado y sin dependencia de la nube | Sí, por diseño | Sí | Normalmente no |

**Conclusión:** hoy **no es competitivo como producto**, porque no lo es todavía. Su valor actual es una base técnica validada: el mismo nivel de detección de firmas que los WAF basados en CRS, con soporte HTTP/3 y recarga en caliente. Las diferencias planificadas (aprendizaje con aprobación humana, inteligencia de amenazas con procedencia, paquetes de configuración firmados con reversión automática, multi-cliente) existen solo como diseño. El rendimiento con cuerpos JSON es el principal punto a resolver antes de confirmar la tecnología.

---

## 5. Instalación y puesta en marcha

**No hay instalación de producto todavía.** La instalación para administradores Linux (Docker Compose, generación de secretos, copias de seguridad, actualizaciones) está diseñada en [docs/phase0/10-docker-compose-design.md](docs/phase0/10-docker-compose-design.md) y se implementará en la Fase 1.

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

1. **Cerrar la Fase 0:**
   - Perfilar la CPU de Coraza con cuerpos JSON para saber qué reglas concentran el coste.
   - Medir NGINX + ModSecurity v3 con el mismo banco de pruebas, como alternativa.
   - Confirmar las cifras en un servidor con núcleos dedicados (Ubuntu Server 24.04 LTS sin escritorio).
   - Decidir la tecnología del plano de datos ([ADR-0002](docs/adr/0002-data-plane-technology.md)).
   - Fijar por digest la imagen de compilación de Go del PoC (limitación L-016).
   - Verificar las licencias.
   - Revisión y aprobación por la organización.
2. **Fases 1 a 9:** todo el producto (ver la tabla de la sección 1 y [docs/phase0/11-roadmap.md](docs/phase0/11-roadmap.md)).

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
