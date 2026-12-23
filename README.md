# WAF Teledata (WAF AI Enterprise)

**Web Application Firewall autoalojado y multi-organización**, construido solo con software libre utilizable comercialmente: Caddy, OWASP Coraza, OWASP CRS 4.25.2 LTS, Go, React y PostgreSQL. No depende de ningún servicio de pago ni de la nube.

Funciona como proxy inverso delante de tus aplicaciones e incluye:
- inspección OWASP CRS por sitio;
- reputación de IP;
- límites de tasa y bots;
- validación de APIs con OpenAPI;
- inspección de mensajes WebSocket y, opcionalmente, de respuestas;
- retos de prueba de trabajo;
- respuesta automática acotada;
- un motor de aprendizaje que propone reglas que **una persona aprueba**;
- un panel web con MFA (TOTP o llaves de seguridad) y auditoría;
- varias organizaciones aisladas entre sí, con nodos dedicados opcionales;
- varios nodos con estado compartido y una dirección de servicio común con conmutación por fallo.

> [!IMPORTANT]
> **Estado (2026-12-23): las 10 fases están completadas.** Fases 0–9 del roadmap y Fase 10 (limitaciones de categoría A, 7 etapas), con tags `phase-0-complete` … `phase-10-complete` y CI en verde. Resultado de la Fase 10: [informe final](docs/phase10/final-report.md).
>
> **Cómo se ha validado:** con pruebas automáticas (unitarias, de integración con PostgreSQL real y de extremo a extremo con tráfico real) en un laboratorio de máquinas virtuales. Hasta ahora **no ha protegido ningún sitio en producción**.
>
> **Adecuado para:** pilotos controlados.
>
> **Antes del primer sitio real, revisa:**
> - la protección del origen (L-022);
> - `TRUSTED_PROXIES` si hay CDN (L-033);
> - la emisión ACME con una CA real (L-021);
> - la licencia del código propio (L-007).

---

## Índice

1. [Qué puede hacer hoy](#1-qué-puede-hacer-hoy)
2. [Arquitectura](#2-arquitectura)
3. [Ataques que detiene y rendimiento medido](#3-ataques-que-detiene-y-rendimiento-medido)
4. [Guía de instalación](#4-guía-de-instalación)
5. [Guía de implementación (puesta en servicio por etapas)](#5-guía-de-implementación-puesta-en-servicio-por-etapas)
6. [Limitaciones vigentes](#6-limitaciones-vigentes)
7. [Estado por fases y evidencias](#7-estado-por-fases-y-evidencias)
8. [Documentación](#8-documentación)
9. [Licencia](#9-licencia)

---

## 1. Qué puede hacer hoy

Todo lo de esta sección está implementado y verificado con pruebas ejecutadas. La evidencia de cada fase está en [`docs/evidence/`](docs/evidence/).

### Proxy inverso y WAF por sitio
- **Proxy:** Caddy 2.11.9 con TLS automático (ACME) o interno, varios dominios por sitio y HTTP/1.1, HTTP/2 y HTTP/3.
- **Inspección:** OWASP CRS 4.25.2 LTS con un motor RE2 nativo. La batería oficial de CRS pasa: 4.987 pruebas, 0 fallos.
- **Configuración por sitio:**
  - modo `block` (bloquea), `detect` (solo registra) o `maintenance` (503);
  - nivel de paranoia 1–4;
  - métodos permitidos;
  - límites de cuerpo, de argumentos y de inspecciones simultáneas;
  - exclusiones de falsos positivos **acotadas** a una regla, un campo y una ruta.
- **Fail-closed** ([ADR-0004](docs/adr/0004-fail-closed-inspection.md)):
  - si la inspección no puede hacerse, la petición se rechaza, nunca pasa sin inspeccionar;
  - un host desconocido no llega a ningún origen;
  - al arrancar, el proxy usa el último paquete cuya firma sigue siendo válida; si no hay ninguno, no sirve nada ([ADR-0021](docs/adr/0021-availability.md)).
- **Más cobertura (Fase 10):**
  - **WebSockets:** cada mensaje se inspecciona con el CRS del sitio y se cierra con 1008 si es un ataque.
  - **Respuestas:** inspección opcional por sitio de fugas de datos (CRS 950–956, también con gzip).
  - **JSON:** inyecciones SQL y XSS repartidas entre campos adyacentes (reglas 100110/100111) y límite de profundidad.
- **Cabeceras de seguridad por sitio:** HSTS, `nosniff`, CSP… añadidas a las respuestas del origen y a los rechazos del propio WAF; se quitan `Server` y `X-Powered-By`.
- **Admisión ante sobrecarga:** límites de inspecciones simultáneas por sitio, organización y nodo, con métricas y alerta al 80 %.

### Configuración firmada y segura ([ADR-0003](docs/adr/0003-signed-config-bundles.md))
- **Firma:** toda la configuración viaja en paquetes firmados con Ed25519 y con el hash de cada fichero.
- **Aplicación:** el agente del nodo verifica la firma, rechaza versiones antiguas y aplica el paquete de forma atómica. Después lanza sondas: cada sitio debe responder y un sitio en bloqueo debe bloquear un ataque de prueba.
- **Reversión:** si algo falla, vuelve solo a la última versión buena.
- **Sin dependencia en tiempo real:** el plano de datos no llama al de control mientras sirve peticiones. Si caen la base de datos, el panel o los feeds, sigue protegiendo ([ADR-0001](docs/adr/0001-data-plane-control-plane-separation.md); probado con el plano de control parado 2 minutos, sin una sola petición fallida).

### Eventos de seguridad ([ADR-0009](docs/adr/0009-security-events-audit-writer.md))
- **Qué guarda:** cada bloqueo o detección queda en PostgreSQL con sitio, host, reglas, categoría e IP.
- **Qué no guarda nunca:** credenciales, cookies, tokens ni cuerpos (se redactan en origen).
- **Si cae el plano de control:** los eventos esperan en una cola en disco y se ingieren después, sin duplicados.
- **Retención:** configurable (`EVENT_RETENTION_DAYS`, 90 días por defecto).
- **Estado efectivo:** cada evento lleva el código HTTP final y su origen (WAF, proxy u origen); `X-Request-Id` es el ID del evento.
- **Descartes visibles:** si una inundación llena la cola, los descartes se cuentan por sitio y hay alerta al 80 % del spool.

### Panel de gestión ([ADR-0010](docs/adr/0010-dashboard-security.md))
- **Contenido:** resumen, búsqueda de eventos, sitios (con indicador de *cambios sin publicar*), publicación, inteligencia de amenazas, aprendizaje, respuesta automática, uso, usuarios y auditoría.
- **Acceso:**
  - contraseña argon2id y segundo factor obligatorio: app TOTP o **llave de seguridad / passkey (WebAuthn)**;
  - un administrador puede restablecer la contraseña o los segundos factores de otro usuario (auditado);
  - bloqueo tras 5 fallos y límite de intentos por IP guardado en PostgreSQL, común a todas las instancias;
  - protección CSRF y XSS;
  - cabeceras de seguridad.
- **Roles:** `admin`, `operator`, `analyst`, `viewer`, más `platform` para el proveedor.
- **Auditoría:** cada acción con privilegios queda registrada en una **cadena de hashes verificable**.
- **Exposición:** solo escucha en la interfaz de gestión (`127.0.0.1` por defecto; se accede por túnel SSH o VPN).

### Inteligencia de amenazas ([ADR-0011](docs/adr/0011-threat-intelligence.md))
- **Fuentes:** feeds gratuitos (Spamhaus DROP IPv4/IPv6 y salidas de Tor solo como señal) y entradas manuales de bloqueo o permiso con caducidad.
- **Política anti-falsos positivos:** una fuente poco fiable no bloquea sola, y una lista de permitidos siempre gana.
- **Aplicación:** el proxy aplica una instantánea firmada y la caducidad por sí mismo.

### Comportamiento y bots ([ADR-0012](docs/adr/0012-behavioural-detection.md))
- **Límites de tasa:** por IP, sesión o sitio.
- **Fuerza bruta en el login:** se detecta el fallo por código, redirección o texto de la respuesta (sin leer contraseñas), con bloqueo por cuenta.
- **Detección:** credential stuffing (respondido con retos en todos los nodos), picos de tráfico y puntuación de bots.
- **Estado compartido entre nodos** ([ADR-0018](docs/adr/0018-shared-behaviour-state.md)): contadores, bloqueos y modo stuffing se intercambian cada 2 s a través del agente y sobreviven a un reinicio; clave de retos común con rotación.
- **CDN:** soporte de CDN o balanceador con `TRUSTED_PROXIES`.

### Protección avanzada ([ADR-0014](docs/adr/0014-advanced-protection.md))
- **Validación de APIs con OpenAPI 3.0/3.1 (JSON o YAML):** rutas, métodos, parámetros, cabeceras, cookies, cuerpos JSON, form y multipart. Un sitio en bloqueo devuelve 400 y el evento no lleva los valores.
- **Retos de prueba de trabajo** autoalojados: sin CAPTCHA de terceros y con CSP estricta.
- **Respuesta automática:**
  - **qué bloquea:** IPs con ráfagas de ataques o fuerza bruta repetida, y escalado a /24 (/48 en IPv6), **nunca más amplio**;
  - **límites:** un tope por hora (el resto queda pendiente de una persona), y todo bloqueo caduca;
  - **nunca bloquea:** rangos protegidos, proxies de confianza, listas de permitidos ni la sonda del propio agente;
  - **modo inicial:** `monitor` (solo propone).

### Aprendizaje continuo con aprobación humana ([ADR-0013](docs/adr/0013-continuous-learning.md), [ADR-0007](docs/adr/0007-learning-isolation.md))
- **Qué propone:** agrupa ataques y falsos positivos y genera reglas candidatas (exclusiones acotadas o parches virtuales).
- **Comprobaciones previas:** cada candidata pasa un linter de seguridad y una **reproducción con Coraza + CRS reales**, con métricas reproducibles.
- **Aprobación:** **ninguna regla generada llega a producción sin aprobación humana**; se puede exigir la de dos personas. Hay versiones, reversión e informes de falso positivo con reversión automática.
- **Fase de sombra** ([ADR-0019](docs/adr/0019-learning-shadow-and-monitoring.md)): una regla aprobada se observa con tráfico real (sin bloquear) hasta que una persona la promueve; el panel muestra sus cifras.
- **Vigilancia:** los parches virtuales actúan antes que CRS; una exclusión que empieza a recibir tráfico de ataque desde 3 orígenes se retira sola. Umbrales por organización y por sitio.

### Multi-organización, varios nodos y medición de uso ([ADR-0015](docs/adr/0015-commercial-readiness.md))
- **Organizaciones aisladas:** RLS forzada en PostgreSQL. Una prueba negativa entre organizaciones comprueba que ninguna lee ni modifica datos de otra.
- **Rol `platform`:** existe solo en la organización proveedora. Gestiona organizaciones (alta, primer administrador, suspensión con motivo), nodos y feeds. Ve conteos y uso, **nunca el contenido de un cliente**.
- **Administración delegada:** cada cliente gestiona sus usuarios, sitios, reglas e inteligencia de amenazas.
- **Publicación por organización:** el borrador de un cliente nunca sale por la publicación de otro.
- **Bloqueos por organización:** los bloqueos manuales y automáticos de un cliente solo afectan a sus sitios.
- **Nodos adicionales en modo pull:** cada nodo tiene su token, descarga el paquete firmado y lo verifica igual que el primero. Una publicación llegó a dos nodos en 3 s (medido).
- **Medición de uso:** peticiones por sitio y minuto, con totales por organización.
- **Nodos dedicados (pools):** el rol `platform` puede asignar una organización a sus propios nodos; sus sitios solo se publican allí y salen de los nodos compartidos.

### Disponibilidad y seguridad de la plataforma (Fase 10)
- **Dirección de servicio compartida** ([`deploy/ha.yaml`](deploy/ha.yaml), keepalived): la dirección pasa a un nodo cuyo proxy sirve un paquete firmado. Medido en laboratorio: caída de un nodo, 0,6–1,7 s sin servicio; mantenimiento planificado, 0 s.
- **Host de gestión sin tráfico** ([`deploy/control-only.yaml`](deploy/control-only.yaml)): la clave de firma puede vivir en un host que no sirve tráfico; los nodos suben sus eventos.
- **PostgreSQL solo con TLS 1.3** en la red (`verify-full`) y el superusuario rechazado por red ([ADR-0020](docs/adr/0020-platform-security.md)).

### Operación (Fase 8)
- **Copias de seguridad y restauración:** con scripts; simulacro medido con **RTO 12,4 s / RPO 6 s**.
- **Runbook de operaciones:** salud, copias, restauración, actualizaciones, claves e incidentes.
- **Imágenes:** Debian 13 distroless fijadas por digest.
- **Puertas de CI:** Trivy (0 CRITICAL), govulncheck y `npm audit`. El escaneo ZAP no encontró nada High.

---

## 2. Arquitectura

```
                    Internet
                       │
   (dirección compartida con keepalived, o balanceador/DNS del operador)
                       │
     ┌─────────────────┴─────────────────┐
     ▼                                   ▼
┌──────────────── Nodo 1 ─────────────┐ ┌─────── Nodo N (opcional) ───────┐
│ waf-proxy: Caddy + Coraza + CRS     │ │ waf-proxy                        │
│   + waf_intel, waf_ratelimit,       │ │ waf-agent (modo pull, token,     │
│     waf_bot, waf_api, waf_events    │ │   pool del nodo)                 │
│ waf-agent: verifica y aplica        │ └───────────────┬──────────────────┘
│   paquetes firmados                 │                 │ https: paquetes,
│                                     │                 │ eventos y estado
└──────┬───────────────────────┬──────┘                 │
       │ eventos (cola en disco)│ paquetes firmados      │
       ▼                       │                         ▼
┌─────────────── Plano de control (red interna; panel en MGMT_IP) ────────────┐
│ api (panel + API, firma los paquetes) · ingestor · intel-worker · learning  │
│ PostgreSQL 17 (RLS por organización)                                         │
└──────────────────────────────────────────────────────────────────────────────┘
       Servidores de origen ◀── solo reciben tráfico desde el WAF
```

- **Puertos:** solo `waf-proxy` publica puertos (80/443 en `PUBLIC_IP`).
- **Servicios internos:** PostgreSQL, la API de administración de Caddy (socket Unix) y los servicios internos nunca se exponen.
- **Panel:** solo en `MGMT_IP`.
- **Plano de control solo:** con `control-only.yaml` el host de gestión no lleva proxy; todos los nodos van en modo pull.

---

## 3. Ataques que detiene y rendimiento medido

| Categoría | Reglas CRS | Validación |
|-----------|------------|------------|
| Inyección SQL | 942xxx | ✅ En URL y en cuerpo JSON (pruebas propias y de extremo a extremo) |
| Cross-Site Scripting (XSS) | 941xxx | ✅ En URL y en formulario |
| Ejecución remota de comandos / inyección de comandos | 932xxx | ✅ En URL y en atributos XML |
| Path traversal / inclusión local de archivos | 930xxx | ✅ |
| Inclusión remota, PHP, Node.js, Java, fijación de sesión | 931/933/934/944/943xxx | Batería oficial de CRS (go-ftw) |
| Ataques de protocolo (smuggling, división de respuestas), anomalías HTTP, multipart | 920–922xxx | Batería oficial de CRS |
| Escáneres y herramientas automáticas | 913xxx | ✅ |
| Fuerza bruta, credential stuffing, abuso de tasa, bots | Módulos propios | ✅ Pruebas de extremo a extremo de las Fases 5 y 7 |
| Peticiones que violan la especificación OpenAPI (asignación masiva, tipos o rangos inválidos) | `waf_api` | ✅ Pruebas de extremo a extremo de la Fase 7 |
| IPs de mala reputación | `waf_intel` | ✅ Pruebas de extremo a extremo de la Fase 4 |
| Ataques dentro de mensajes WebSocket | CRS por mensaje | ✅ Pruebas de extremo a extremo de la Fase 10 (etapa 2) |
| SQLi y XSS repartidos entre campos JSON adyacentes | 100110/100111 | ✅ Pruebas de extremo a extremo de la Fase 10 (etapa 1) |
| Fugas de datos en respuestas | 950–956xxx | ✅ Opcional por sitio (Fase 10, etapa 2) |

**Coste medido** en PL1, frente al proxy sin WAF:
- **Peticiones normales:**
  - GET: **+2,1 ms**;
  - JSON de 0,5 KB: **+9,6 ms**;
  - JSON con un campo de 16,5 KB: **+18 ms**.
- **JSON de 904 campos:** **116 ms p95** (eran 324 ms antes de la Fase 10; rendimiento con 4 CPU de 11 a 37 req/s, con la misma detección). El objetivo de 50 ms no se alcanza; el coste crece con el número de campos y se acota con los límites de cada sitio.
- **Comparación:** con las mismas reglas, NGINX + ModSecurity v3 fue entre 3 y 5 veces más lento.
- **Dónde se midió:** máquinas virtuales en un hipervisor compartido; son cifras orientativas, sin medición en hardware dedicado. Detalle en [PERFORMANCE_AUDIT.md](docs/audit/PERFORMANCE_AUDIT.md).

---

## 4. Guía de instalación

Guías completas, en inglés:
- [docs/operations/deploy-data-plane.md](docs/operations/deploy-data-plane.md): instalación, sitios y cada función.
- [docs/operations/runbook.md](docs/operations/runbook.md): operación.

### 4.1 Requisitos
- Linux (Debian o Ubuntu LTS) con **Docker Engine y Docker Compose v2**, `openssl`, `git`.
- **Recursos:** la validación se hizo en una VM con 4 vCPU y 8 GB de RAM (unas 230 req/s con JSON de 0,5 KB, en un hipervisor compartido). No hay cifras de capacidad en hardware dedicado (L-006, L-015): dimensiona con tu propio tráfico.
- **Red:**
  - una IP del host para el WAF (`PUBLIC_IP`) con los puertos 80/443 libres;
  - DNS público de tus dominios apuntando a ella (para ACME);
  - acceso de gestión por SSH o VPN.
- **Orígenes:** alcanzables desde el host. Si están fuera de Docker, **deben aceptar tráfico solo desde el WAF** ([`deploy/nftables/origin-protect.nft.sample`](deploy/nftables/origin-protect.nft.sample)).

### 4.2 Instalar

```bash
git clone https://github.com/davielsant/waf_teledata.git
cd waf_teledata/deploy
cp .env.example .env
```

Edita `.env`:
- **Obligatorio:** `PUBLIC_IP`.
- **Recomendado:**
  - `ACME_EMAIL` (correo para Let's Encrypt);
  - `MGMT_IP` (deja `127.0.0.1` si gestionas por túnel SSH);
  - `TRUSTED_PROXIES` si hay CDN o balanceador delante;
  - `EVENT_RETENTION_DAYS`.

```bash
bash scripts/install.sh
```

`install.sh` hace, por orden:
1. comprobaciones previas (Docker, IP configurada, puertos libres);
2. compilación de las imágenes;
3. generación de la clave de firma y de las contraseñas internas en `secrets/`;
4. arranque de todo.

El proxy queda en **fail-closed** (503 para todo) hasta la primera publicación.

### 4.3 Primer administrador y acceso al panel

```bash
docker compose exec api /usr/local/bin/api create-admin -email tu@empresa.com   # muestra una contraseña temporal una vez
```

Desde tu equipo:

```bash
ssh -N -L 18443:127.0.0.1:8443 usuario@host-del-waf
```

Luego abre `http://localhost:18443/` (usa `localhost`: las llaves de seguridad están ligadas a ese nombre):
- **Organización:** `teledata` (la organización proveedora creada en la instalación).
- **Primer acceso:** el panel exige registrar un segundo factor (app TOTP RFC 6238, o una llave de seguridad / passkey) y cambiar la contraseña.

### 4.4 Primer sitio
1. **Panel → Protected sites → New site:**
   - nombre;
   - dominios;
   - origen (`http://ip-o-nombre:puerto`);
   - `mode: detect`, `paranoia_level: 1`, `tls: acme`.
2. **Publish to WAF.** En **Overview** comprueba que el *bundle en vigor* es la versión publicada.
3. **Prueba:**

   ```bash
   curl -I https://tu-dominio/                       # servido por el origen
   curl -I "https://tu-dominio/?id=1'%20OR%20'1'='1"  # en detect: servido y registrado en Events
   ```

### 4.5 Copias de seguridad (desde el primer día)

```bash
bash scripts/backup.sh   # backups/waf-backup-<UTC>.tar.gz: BD, paquetes, certificados, secrets/ y .env
```

- **Programación:** prográmalo cada hora (ejemplo de cron en el [runbook §2](docs/operations/runbook.md)).
- **Protección:** la copia **contiene la clave de firma**; cífrala y guárdala fuera del host.
- **Restauración:** `bash scripts/restore.sh <archivo>`.

### 4.6 Actualizar a una versión nueva
1. Haz una copia de seguridad.
2. `git pull`, o checkout del tag nuevo.
3. Ejecuta `bash scripts/upgrade-roles.sh`.
   - Desde la Fase 10, una vez: `bash scripts/pg-tls.sh` (PostgreSQL con TLS) y, si no existe, `secrets/challenge_key` (ver el runbook).
4. Ejecuta `docker compose build && docker compose up -d`. Las migraciones se aplican solas (hasta la 000012).
5. Publica desde el panel.

Más detalle y la reversión en el [runbook §4](docs/operations/runbook.md).

### 4.7 Nodos adicionales (opcional)
1. **Panel → Platform → Nodes → Enrol node.** Copia el token, que solo se muestra una vez.
2. **En el host nuevo:** usa [`deploy/node/compose.yaml`](deploy/node/compose.yaml) con:
   - `secrets/node_token`;
   - `secrets/bundle.pub` (copiado del primer nodo);
   - un `.env` con `PUBLIC_IP` y `CONTROL_URL`. `CONTROL_URL` debe ir por **https** si sale de una red privada.
3. Ejecuta `docker compose -f compose.yaml up -d`. El nodo arranca en fail-closed, descarga el paquete firmado de su pool, lo verifica, sube sus eventos y aparece como *in sync*.
4. **Dirección compartida (opcional):** [`deploy/ha.yaml`](deploy/ha.yaml) en todos los nodos, con `net.ipv4.ip_nonlocal_bind=1` y las variables `HA_*` ([guía §3.13](docs/operations/deploy-data-plane.md)). Los nodos deben compartir segmento de capa 2.
5. **Por tu cuenta:** los certificados de los sitios en cada nodo (almacenamiento compartido o DNS-01; L-051).

---

## 5. Guía de implementación (puesta en servicio por etapas)

Orden recomendado para proteger un sitio sin romperlo:

| Etapa | Qué hacer | Cuándo avanzar |
|-------|-----------|----------------|
| 1. Observar | Sitio en `detect`, PL1. Revisa **Events** a diario. | Cuando los eventos sean ataques reales o falsos positivos ya explicados (1–2 semanas de tráfico normal) |
| 2. Ajustar | Para cada falso positivo: **Report false positive**, después una exclusión acotada (regla + campo + ruta) o la candidata del motor de aprendizaje. Declara los métodos de las APIs REST (`allowed_methods`). **Nunca** desactives categorías enteras. | Sin falsos positivos nuevos durante varios días |
| 3. Bloquear | `mode: block` y publicar. Vigila **Events** y **Overview**. | Estable |
| 4. Comportamiento | Límites de tasa en rutas sensibles (`/login`, `/api`), `login_protection` con el código de fallo de tu aplicación, `bot`. Configura `TRUSTED_PROXIES` si hay CDN. | Sin bloqueos legítimos |
| 5. APIs | `api_security` con tu documento OpenAPI en `"mode": "log"`. Revisa los eventos `api-schema`. | El documento cubre todas las llamadas reales |
| 6. Respuesta automática | Añade a **rangos protegidos** tus oficinas, la monitorización y los socios. Deja `monitor` y revisa las propuestas. | Las propuestas son correctas; entonces `enforce` |
| 7. Aprendizaje | Revisa las candidatas en **Learning**: lee la reproducción y las métricas antes de aprobar. Exige dos aprobaciones si quieres. | Continuo |
| 8. Subir PL (opcional) | PL2 solo tras volver a pasar por las etapas 1–3 | — |

**Si el WAF presta servicio a varios clientes:**
- da el rol `platform` a un usuario del proveedor;
- en **Platform**, crea la organización y su primer administrador. La contraseña temporal se entrega por otro canal; el administrador gestiona su organización por sí mismo;
- para suspender una organización: **Suspend** (con motivo) y después publicar;
- para darle nodos propios a un cliente: registra un nodo con un pool nuevo, asigna la organización a ese pool en **Platform** y publica.

---

## 6. Limitaciones vigentes

El registro tiene **47 limitaciones**. La Fase 10 resolvió 7 (L-014, L-023, L-025, L-029, L-042, L-048, L-050) y redujo otras 16, así que **40 siguen vigentes, total o parcialmente**. El registro completo, con su estado, está en [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md), y el balance en el [informe final de la Fase 10](docs/phase10/final-report.md). Resumen:

**Disponibilidad y capacidad**
| ID | Limitación | Qué hacer |
|----|-----------|-----------|
| L-002 | No mitiga DDoS volumétricos que saturan el enlace | Mitigación aguas arriba (operador, CDN, scrubbing) |
| L-047 | **PARCIALMENTE RESUELTA (Fase 10):** con dos o más nodos y `ha.yaml` la conmutación tarda 0,6–1,7 s y el mantenimiento planificado 0 s; el reinicio de un nodo solo sigue costando 9–22 s (lo domina Docker); requiere capa 2 común | Dos nodos con `ha.yaml`; parar keepalived antes de reiniciar |
| L-018 | Con la inspección saturada responde 503 (fail-closed). **MITIGADA (Fase 10):** límites por sitio, organización y nodo, métricas en Uso y alerta al 80 % en el resumen | Ajustar `inspect_max`, la cuota de la organización o añadir CPU |
| L-050 | **RESUELTA (Fase 10):** cuota de inspecciones por organización y nodos dedicados (pools) por cliente; las organizaciones del pool compartido siguen compartiendo nodo | Pool propio para clientes grandes |
| L-053 | Cada publicación reconstruye el WAF de todos los sitios (memoria durante la recarga) | Margen de memoria en el proxy |
| L-015, L-006 | El coste crece con el número de campos JSON. **PARCIALMENTE RESUELTAS (Fase 10):** 904 campos de 324 a 116 ms p95, rendimiento ×3,3, misma detección; no se alcanzan los 50 ms ni hay medición en hardware dedicado | Límites `max_body_bytes`/`max_args` por sitio; no prometer cifras de capacidad |

**Detección**
| ID | Limitación | Qué hacer |
|----|-----------|-----------|
| L-003 | CRS tiene falsos negativos | El WAF es una capa más; corregir la aplicación |
| L-017 | Ataques repartidos entre campos JSON. **PARCIALMENTE RESUELTA (Fase 10):** SQLi y XSS en campos adyacentes (reglas 100110/100111, `json_cross_field`); otros tipos y campos no adyacentes siguen sin cubrirse | Activar `block` tras observar en `log`; validación en la aplicación |
| L-005 | BOLA/IDOR no detectables | Autorización en la aplicación |
| L-004 | WebSockets. **PARCIALMENTE RESUELTA (Fase 10):** con la política `websocket` se inspecciona cada mensaje con CRS (cierre 1008); sin compresión; binarios no UTF-8 y mensajes del origen solo se registran | Activar `websocket` en sitios con WebSockets |
| L-014 | Inspección de respuestas. **RESUELTA (Fase 10):** opción por sitio (CRS 950–956), gzip decodificado; más allá del límite configurado no se inspecciona | Activarla donde importen las fugas de datos |
| L-009 | PL ≥ 2 da falsos positivos | Empezar en PL1 + `detect` |
| L-043 | OpenAPI. **PARCIALMENTE RESUELTA (Fase 10):** cabeceras, cookies, form, multipart, formatos, `oneOf` real, importación YAML; lo no cubierto se avisa | Importar en modo `log` y revisar los avisos |

**Proxy, eventos y orígenes**
| ID | Limitación | Qué hacer |
|----|-----------|-----------|
| L-011 | Caddy descarta cabeceras con `_` o `.` | Comprobarlo al dar de alta cada aplicación |
| L-048 | **RESUELTA (Fase 10):** política `response_headers` por sitio | Usar "Use recommended headers" en el sitio |
| L-022 | Un origen accesible directamente salta el WAF; firewall del origen sin probar en producción | Aplicar y verificar `origin-protect.nft.sample` |
| L-021 | ACME solo probado con Pebble | Verificar en el primer sitio real |
| L-019 | `:8081/healthz` visible en la red interna del proxy | — |
| L-023 | Código de estado de los eventos. **RESUELTA (Fase 10):** cada evento lleva el código efectivo y su origen (waf/proxy/origin); `X-Request-Id` = ID del evento | — |
| L-024 | Descarte de eventos en inundaciones extremas. **MITIGADA (Fase 10):** contados por sitio, visibles en Uso/Plataforma, alerta al 80 % del spool y protección del disco | Revisar el ingestor si aparece la alerta |
| L-026 | Los eventos de sitios no registrados van a la organización proveedora | — |

**Comportamiento, retos y respuesta automática**
| ID | Limitación | Qué hacer |
|----|-----------|-----------|
| L-033 | Sin `TRUSTED_PROXIES`, todo el tráfico de una CDN parece una sola IP | Configurarlo siempre con CDN o balanceador |
| L-035 | **PARCIALMENTE RESUELTA (Fase 10):** estado compartido entre nodos cada 2 s; una ráfaga dentro de ese intervalo puede superar el límite; sin plano de control cada nodo aplica el suyo | — |
| L-036 | **PARCIALMENTE RESUELTA (Fase 10):** fallo por código, redirección o texto; bloqueo por cuenta; stuffing respondido con retos. El stuffing más lento que el umbral no se frena | Configurar cómo falla el login de la aplicación |
| L-034, L-037 | Los rangos de Google y Bing están apagados (términos sin revisar) | Revisar términos y activar las fuentes |
| L-044 | **PARCIALMENTE RESUELTA (Fase 10):** clave de retos común a todos los nodos y con rotación; los retos siguen necesitando JavaScript y el pase se comparte tras un NAT | — |
| L-045 | Una IP compartida (CG-NAT) puede quedar bloqueada (solo en los sitios de la organización atacada) | Rangos protegidos; `monitor` primero |
| L-046 | Sin LLM local | — |

**Aprendizaje**
| ID | Limitación | Qué hacer |
|----|-----------|-----------|
| L-038 | **PARCIALMENTE RESUELTA (Fase 10):** fase de sombra con tráfico real; sus cifras salen solo de los eventos y su duración la decide una persona | Observar antes de promover |
| L-039 | La reproducción usa eventos redactados (solo argumentos) | — |
| L-040 | **PARCIALMENTE RESUELTA (Fase 10):** umbrales por organización y sitio; exclusiones de 2–3 reglas sobre un mismo campo tras un informe del operador | — |
| L-041 | **MITIGADA (Fase 10):** vigilancia de exclusiones con retirada automática; un ataque que solo detecta la regla excluida sigue sin verse | La aprobación humana es el control |
| L-042 | **RESUELTA (Fase 10):** los parches virtuales actúan antes que CRS | — |

**Panel, plataforma, nodos y claves**
| ID | Limitación | Qué hacer |
|----|-----------|-----------|
| L-027 | Panel por HTTP en loopback (túnel SSH) | TLS y `API_SECURE_COOKIES=true` si se expone |
| L-028 | **PARCIALMENTE RESUELTA (Fase 10):** llaves de seguridad y restablecimiento por un administrador; sin autoservicio por correo | Users → Reset |
| L-029 | **RESUELTA (Fase 10):** límite de intentos guardado en PostgreSQL | — |
| L-030 | El nombre de un sitio borrado no se reutiliza | Prefijo de cliente en los nombres |
| L-052 | `platform` ve conteos y uso de todas las organizaciones; solo él gestiona los feeds | Por diseño |
| L-051 | **PARCIALMENTE RESUELTA (Fase 10):** los nodos suben sus eventos; los certificados siguen sin sincronizarse; tokens sin caducidad | Ver §4.7 |
| L-008 | Clave de firma en un fichero (sin HSM) | Permisos y copias cifradas |
| L-020 | **PARCIALMENTE RESUELTA (Fase 10):** el plano de control puede ir solo (`control-only.yaml`), sin tráfico; la separación física la decide el operador | Host de gestión sin proxy |
| L-025 | **RESUELTA (Fase 10):** PostgreSQL solo con TLS 1.3 y superusuario rechazado por red | — |

**Dependencias y licencias**
| ID | Limitación | Qué hacer |
|----|-----------|-----------|
| L-049 | `go-jose` v3: 4 avisos sin corrección, no alcanzables (aceptados; el CI vigila) | — |
| L-007 | Fuentes de datos de categoría B por revisar; **licencia del código propio sin decidir** | Decidir antes de distribuir |
| L-016 | Las imágenes de las herramientas de prueba van fijadas solo por tag | — |

---

## 7. Estado por fases y evidencias

| Fase | Contenido | Estado |
|------|-----------|--------|
| 0 — Arquitectura y validación | Diseño, modelo de amenazas, licencias, PoC, elección del motor | ✅ 2026-12-14 · 12/12 criterios |
| 1 — Proxy inverso | Docker Compose, TLS, multidominio, fail-closed, paquetes firmados | ✅ 2026-12-14 · 15/15 |
| 2 — WAF operativo | Coraza + CRS por sitio, eventos, falsos positivos | ✅ 2026-12-14 · 11/11 |
| 3 — Panel de gestión | MFA, roles, sitios, publicación, auditoría | ✅ 2026-12-14 · 12/12 |
| 4 — Inteligencia de amenazas | Feeds, reputación, caducidad | ✅ 2026-12-15 · 12/12 |
| 5 — Comportamiento | Límites de tasa, fuerza bruta, bots | ✅ 2026-12-15 · 12/12 |
| 6 — Aprendizaje continuo | Agrupación, candidatas, reproducción, aprobación humana | ✅ 2026-12-15 · 13/13 |
| 7 — Protección avanzada | OpenAPI, retos, respuesta automática | ✅ 2026-12-15 · 11/11 |
| 8 — Endurecimiento | Auditoría, escaneos, restauración medida, carga y fallos, runbook | ✅ 2026-12-15 · 10/10 |
| 9 — Preparación comercial | Organizaciones, administración delegada, varios nodos, medición de uso | ✅ 2026-12-16 · 8/8 |
| 10 — Limitaciones de categoría A | 7 etapas: rendimiento, cobertura, eventos, estado compartido, aprendizaje, seguridad de plataforma, disponibilidad | ✅ 2026-12-23 · [informe final](docs/phase10/final-report.md) |

Los criterios de cada fase están en `docs/phaseN/acceptance-criteria.md` (la Fase 0, en [docs/phase0/12-phase0-acceptance-criteria.md](docs/phase0/12-phase0-acceptance-criteria.md)); los de la Fase 10, en cada `docs/phase10/stage-N.md`. Las evidencias, en [`docs/evidence/`](docs/evidence/).

**Pendiente (§15 del informe final):**
- sincronizar certificados entre nodos (resto de L-051);
- alertas por correo o webhook;
- reducir más el coste de inspección de JSON grandes (objetivo de 50 ms);
- L-053: no reconstruir el WAF de los sitios sin cambios en cada publicación;
- probar `ha.yaml` con dos hosts reales en la LAN (requiere autorización).

---

## 8. Documentación

| Documento | Contenido |
|-----------|-----------|
| [Guía de despliegue](docs/operations/deploy-data-plane.md) | Instalación, sitios y cada función (Fases 1–10) |
| [Runbook](docs/operations/runbook.md) | Salud, copias, restauración, actualizaciones, claves, incidentes |
| [Limitaciones conocidas](docs/KNOWN_LIMITATIONS.md) | Registro completo y su estado |
| [ADR](docs/adr/README.md) | Decisiones de arquitectura (0001–0021) |
| [Fase 10](docs/phase10/final-report.md) | Informe final de las limitaciones de categoría A y un documento por etapa |
| [Auditoría de seguridad](docs/audit/SECURITY_AUDIT_PHASE8.md) | Escaneos y hallazgos |
| [Auditoría de rendimiento](docs/audit/PERFORMANCE_AUDIT.md) | Mediciones y causas |
| [Arquitectura (Fase 0)](docs/phase0/01-executive-architecture.md) | Propuesta, componentes, red, flujo de datos, esquema, modelo de amenazas |
| [Licencias](docs/phase0/08-dependency-license-inventory.md) | Inventario y política de licencias de las dependencias |
| [Hoja de ruta](docs/phase0/11-roadmap.md) | Fases 0–9 |
| [Metodología de pruebas](docs/testing/methodology.md) | Entornos, capas y criterios |

Los documentos técnicos están en inglés.

---

## 9. Licencia

Todavía **no se ha elegido una licencia** para el código propio del proyecto. Mientras tanto, aplican los derechos por defecto del autor. Los componentes de terceros conservan sus licencias: ver [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) y el [inventario](docs/phase0/08-dependency-license-inventory.md). Ninguna dependencia obligatoria es de pago.
