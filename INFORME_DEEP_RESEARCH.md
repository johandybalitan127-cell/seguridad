# INFORME DE INVESTIGACIÓN (DEEP RESEARCH): DESPLIEGUE DE APLICACIONES NODE.JS EN PRODUCCIÓN

**Asignatura:** Seguridad en el Desarrollo de Software / Ciberseguridad  
**Proyecto:** SecureVault  
**Fase:** Fase 0 (Preparatoria para Despliegue en Producción)  
**Fecha:** Noviembre 2026  

---

## Resumen Ejecutivo

El presente informe técnico sintetiza el estado del arte sobre el despliegue seguro, escalable y resiliente de aplicaciones Node.js en entornos productivos. En el ciclo de desarrollo de software moderno, una aplicación no se considera concluida al superar las pruebas en el entorno local del desarrollador («en mi máquina funciona»), sino cuando reside en una infraestructura expuesta públicamente, protegida por capas criptográficas robustas (TLS 1.3), mitigaciones contra amenazas persistentes y mecanismos automatizados de recuperación ante fallos. Se analizan de forma comparativa modelos de servicio (PaaS vs. Contenedores vs. IaaS), gestión rigurosa de secretos criptográficos, proxies inversos, pipelines CI/CD y políticas de seguridad operacionales. Finalmente, se fundamenta y propone el plan de despliegue para el sistema **SecureVault**.

---

## 1. PaaS vs. Contenedores (Docker) vs. VPS / IaaS

| Criterio | PaaS (Render, Railway, Fly.io, Heroku) | Contenedores (Docker / ECS / GKE) | VPS / IaaS (AWS EC2, DigitalOcean, Hetzner) |
|---|---|---|---|
| **Nivel de Control** | Bajo (Abstracción casi total de la infraestructura). | Medio-Alto (Control del entorno de ejecución y SO base). | Total (Acceso root al kernel, red, cortafuegos y sistema operativo). |
| **Curva de Aprendizaje** | Mínima. Despliegue directo vía `git push`. | Media. Requiere crear y optimizar Dockerfiles y orquestación. | Alta. Configuración manual de seguridad, SSH, Nginx, parches de SO. |
| **Mantenimiento Operativo** | Cero mantenimiento de servidor por parte del desarrollador. | Mantenimiento de imágenes base y escaneo de vulnerabilidades. | Alto. Hardening de SSH, actualizaciones de paquetes, fail2ban. |
| **Costos Iniciales** | Planes gratuitos o de muy bajo costo ($5-$10/mes). | Modelos basados en consumo de recursos (CPU/RAM). | Fijo predecible ($4-$6/mes), pero requiere tiempo humano de administración. |
| **Escalabilidad** | Automática o en un clic (Vertical y Horizontal). | Alta y elástica mediante Kubernetes u orquestadores. | Manual (crear snapshots, configurar balanceadores de carga). |

**Conclusión:** Para equipos ágiles y proyectos con alta demanda de seguridad a nivel de aplicación como SecureVault, las plataformas PaaS eliminan los vectores de ataque a nivel de sistema operativo desactualizado, permitiendo concentrar el esfuerzo en la capa de software y secrets management.

---

## 2. Comparativa de Plataformas de Despliegue (Planes Actuales)

1. **Render (PaaS)**:
   - *Límites & Free Tier:* Ofrece Web Services gratuitos con 512 MB de RAM.
   - *Suspensión por inactividad:* Sí, el tier gratuito entra en hibernación tras 15 minutos sin tráfico entrante (cold start de ~50 segundos).
   - *Bases de Datos:* PostgreSQL administrado con 1 GB de almacenamiento (expira a los 30 días en tier gratuito).
   - *HTTPS:* Certificados TLS automáticos y renovación transparente vía Let's Encrypt.
   - *Regiones:* Oregón (EE.UU.), Ohio (EE.UU.), Fráncfort (Alemania), Singapur.

2. **Railway (PaaS)**:
   - *Límites & Free Tier:* Modelo de crédito mensual ($5 USD de prueba gratuita en plan Hobby/Trial).
   - *Suspensión por inactividad:* No duerme mientras disponga de créditos de ejecución.
   - *Bases de Datos:* Plugins nativos de PostgreSQL, MySQL, Redis y MongoDB con un solo clic.
   - *HTTPS:* Dominios `.up.railway.app` y personalizados con HTTPS forzado y certificado automático.
   - *Regiones:* US-West (California) y Europa.

3. **Fly.io (PaaS basada en micro-VMs)**:
   - *Límites & Free Tier:* Permite ejecutar micro-VMs de 256 MB de RAM de forma continua dentro de la cuota de recursos gratuitos.
   - *Suspensión por inactividad:* Configurable mediante parámetro `auto_stop_machines = true/false`.
   - *Bases de Datos:* PostgreSQL Lite / HA montado sobre volúmenes persistentes en bloque NVMe.
   - *HTTPS:* Terminación TLS automática en el edge global mediante certificados emitidos por Let's Encrypt.
   - *Regiones:* Más de 30 regiones globales (incluyendo Santiago de Chile, São Paulo, Virginia y Ámsterdam).

---

## 3. Gestión de Secretos y Variables de Entorno en Producción

El uso de archivos `.env` es una práctica reservada **exclusivamente para entornos de desarrollo local**. Subir un archivo `.env` al control de versiones es una de las principales fuentes de filtración de credenciales (*credential leak*).

En entornos de producción:
- Los secretos (claves criptográficas como `DATA_ENCRYPTION_KEY`, contraseñas de BD y secretos de sesión) se inyectan en tiempo de ejecución a través de la memoria del proceso (variables del entorno de host o gestores dedicados como AWS Secrets Manager, HashiCorp Vault o el panel cifrado de la plataforma PaaS).
- Un gestor de secretos cifra los valores en reposo, audita cada lectura, permite rotación sin redespliegue de código y restringe el acceso según el principio de mínimo privilegio.

---

## 4. Certificados TLS, Let's Encrypt y HSTS

- **Certificado TLS (Transport Layer Security):** Garantiza confidencialidad (cifrado de extremo a extremo entre navegador y servidor) e integridad (evita ataques Man-In-The-Middle / manipulación de paquetes).
- **Let's Encrypt:** Autoridad de Certificación (CA) abierta y automatizada que utiliza el protocolo **ACME (Automated Certificate Management Environment)**. Verifica el control del dominio mediante desafíos HTTP-01 o DNS-01 y emite certificados válidos por 90 días, renovándolos automáticamente sin intervención humana.
- **HSTS (HTTP Strict Transport Security):** Cabecera HTTP (`Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`) que instruye al navegador a comunicarse **única y exclusivamente mediante HTTPS**, deshabilitando de forma tajante la posibilidad de degradar la conexión a HTTP no seguro (*SSL Stripping*).

---

## 5. Proxies Inversos (Nginx, Caddy) y la Directiva `trust proxy` en Express

Un proxy inverso se sitúa como intermediario entre la red pública e Internet y el servidor Node.js:
- **Funciones:** Terminación TLS (descarga de cómputo criptográfico), mitigación de ataques DoS/DDoS, compresión gzip/brotli, servicio ultrarrápido de archivos estáticos y balanceo de carga.
- **`app.set('trust proxy', 1)` en Express:** Node.js, por ser un runtime monohilo, delega la recepción de paquetes en el proxy. Cuando el proxy reenvía la petición al puerto interno (ej. `localhost:3000`), la IP remota real del cliente se envía en la cabecera `X-Forwarded-For` y el protocolo en `X-Forwarded-Proto`. Sin `trust proxy = 1`, Express creerá que todas las peticiones provienen de `127.0.0.1` (rompiendo el rate limiting) y que la conexión es HTTP inseguro (haciendo que las cookies con bandera `Secure` nunca sean emitidas).

---

## 6. Gestores de Procesos (PM2, systemd) vs. Contenedores y PaaS

- **Gestores Tradicionales (PM2, systemd):** Necesarios en servidores dedicados o VPS para:
  1. Reiniciar automáticamente la aplicación si ocurre una excepción no controlada (`crash`).
  2. Arrancar la aplicación al reiniciar la máquina física o virtual.
  3. Ejecutar Node.js en modo clúster aprovechando todos los núcleos de la CPU.
- **¿Cuándo dejan de ser necesarios?:** En entornos de contenedores (Docker/Kubernetes) o plataformas PaaS (Render, Fly.io), la propia plataforma actúa como orquestador supervisor. Si el proceso de Node.js finaliza con código de error (`process.exit(1)`), el orquestador detecta la caída y levanta un nuevo contenedor de inmediato de forma declarativa, haciendo redundante el uso de PM2.

---

## 7. Integración y Despliegue Continuo (CI/CD) con GitHub Actions

Un pipeline mínimo de CI/CD para Node.js implementa una compuerta de calidad estricta antes de autorizar cualquier cambio a producción:
1. **`npm ci` (Clean Install):** A diferencia de `npm install`, instala estrictamente las versiones congeladas en `package-lock.json`, garantizando reproducibilidad exacta entre máquinas y detectando alteraciones maliciosas del árbol de dependencias.
2. **`npm audit --audit-level=high`:** Inspecciona el catálogo de dependencias contra la base de datos de vulnerabilidades conocidas (CVEs), deteniendo el pipeline si se detecta un riesgo severo.
3. **Pruebas automatizadas (`npm test`):** Ejecuta la batería de pruebas criptográficas y de integración.
4. **Deploy:** Solo si los pasos anteriores concluyen con código `0`, el runner se comunica vía webhook o SSH con la plataforma productiva para actualizar la versión en vivo.

---

## 8. Bases de Datos Gestionadas y Seguridad de Conexión

Proveedores serverless como **Neon** (PostgreSQL Serverless) o **Supabase**:
- **Cifrado en tránsito obligatorio (TLS/SSL):** La cadena de conexión exige parámetros de seguridad como `sslmode=require` para que todo el tráfico entre la aplicación Node.js y la base de datos viaje en un túnel criptográfico.
- **Listas blancas de IP (IP Allowlisting):** Restringen los intentos de conexión para que únicamente las direcciones IP estáticas del clúster de la aplicación puedan solicitar acceso al puerto `5432`.
- **Principio de Mínimo Privilegio (PoLP):** El usuario configurado para la aplicación no debe poseer privilegios de superusuario (`postgres`), sino permisos limitados estrictamente a las operaciones DML (`SELECT`, `INSERT`, `UPDATE`, `DELETE`) sobre las tablas de su esquema.

---

## 9. Diferencias Críticas entre Entornos: Desarrollo vs. Producción

| Parámetro | Entorno de Desarrollo (`development`) | Entorno de Producción (`production`) |
|---|---|---|
| **`NODE_ENV`** | Habilita depuración, recarga en vivo y avisos verbosos. | Optimiza el rendimiento de Express y compila vistas en caché. |
| **Manejo de Errores** | Muestra el stack trace y detalle técnico en pantalla/consola. | Muestra mensaje genérico neutro. El stack trace se guarda solo en logs internos. |
| **Logs** | Formato legible para humanos con colores (`pino-pretty`). | Formato JSON estructurado directo a `stdout` para ingesta en ELK / Datadog. |
| **Cookies** | `secure: false` (permite tráfico por HTTP sin TLS en localhost). | `secure: true` (el navegador solo la transmite sobre canales HTTPS reales). |
| **CORS** | Permisivo para orígenes locales (`localhost`, `127.0.0.1`). | Estricto y restringido únicamente al dominio o subdominio oficial de la app. |

---

## 10. Verificaciones de Seguridad Posteriores al Despliegue

Tras publicar en producción, deben ejecutarse las siguientes pruebas defensivas:
1. **Qualys SSL Labs (ssllabs.com):** Evalúa la configuración TLS, suites de cifrado soportadas y resistencia a vulnerabilidades criptográficas (esperado: Calificación A o A+).
2. **SecurityHeaders.com:** Inspecciona la presencia y correcta parametrización de cabeceras HTTP de protección: HSTS, CSP, X-Frame-Options, X-Content-Type-Options y Referrer-Policy (esperado: Calificación A o superior).
3. **OWASP ZAP (Baseline Scan):** Escaneo dinámico DAST automatizado para identificar rutas desprotegidas, fugas de información, cookies sin banderas o fallos de inyección.
4. **Pruebas manuales de penetración:** Verificación de bloqueo de fuerza bruta (recibir HTTP 429), prevención de IDOR al consultar UUIDs ajenos y confirmación de que contraseñas y notas residen cifradas e ilegibles en la base de datos.

---

## Plan de Despliegue Propuesto para SecureVault

1. **Plataforma Elegida:** **Render / Railway**.  
   *Justificación:* Soporte nativo para Node.js LTS, aprovisionamiento automatizado de HTTPS vía Let's Encrypt, aislamiento de procesos, reinicio automático y soporte para bases de datos PostgreSQL gestionadas con TLS obligatorio.
2. **Arquitectura:**  
   `Cliente (Navegador) ──[HTTPS/TLS 1.3]──> Proxy Inverso / CDN Edge ──[trust proxy=1]──> Node.js Express (SecureVault) ──[TLS Cifrado]──> PostgreSQL Managed DB`
3. **Manejo de Secretos:**  
   Inyección directa desde el panel de variables de entorno de la plataforma (`DATA_ENCRYPTION_KEY`, `SESSION_SECRET`, `DATABASE_URL`).
4. **Pipeline Automatizado:**  
   GitHub Actions configurado en `.github/workflows/ci.yml` ejecutando `npm ci`, `npm audit` y `npm test` antes de cada despliegue.

---

## Referencias Bibliográficas

1. **OWASP Foundation.** (2025). *OWASP Top 10:2025 Application Security Risks*. https://owasp.org/Top10/
2. **Node.js Documentation.** (2026). *Security Best Practices for Node.js in Production*. Node.js Official Docs. https://nodejs.org/en/docs/guides/security/
3. **Express.js Community.** (2026). *Production Best Practices: Performance and Reliability*. https://expressjs.com/en/advanced/best-practice-performance.html
4. **Internet Engineering Task Force (IETF).** (2018). *The Transport Layer Security (TLS) Protocol Version 1.3 (RFC 8446)*. https://tools.ietf.org/html/rfc8446
5. **National Institute of Standards and Technology (NIST).** (2020). *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) (SP 800-38D)*. https://csrc.nist.gov/
6. **Mozilla Developer Network (MDN).** (2026). *Strict-Transport-Security (HSTS) and Content Security Policy (CSP)*. Mozilla Foundation. https://developer.mozilla.org/
