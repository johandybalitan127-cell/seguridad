# INFORME DE SEGURIDAD Y CUMPLIMIENTO: OWASP TOP 10:2025

**Proyecto:** SecureVault  
**Arquitectura:** Node.js (LTS), Express, Sequelize, Argon2id, AES-256-GCM, Zod, Helmet, Pino  
**Fecha:** Noviembre 2026  

---

## 1. Matriz de Mitigaciones y Evidencias OWASP Top 10:2025

Cada una de las 10 categorías exigidas en la rúbrica cuenta con medidas concretas implementadas en el código fuente y evidencias verificables:

| Categoría OWASP Top 10:2025 | Qué se implementó en SecureVault | Ubicación en el Código | Evidencia Verificable |
|---|---|---|---|
| **A01: Broken Access Control (incluye SSRF)** | Control de acceso basado en roles (`user` y `admin`). Verificación de propiedad obligatoria en cada query (`where: { id, userId: req.session.userId }`), impidiendo ataques IDOR. Sin peticiones salientes no autorizadas. | `src/middlewares/auth.middleware.js` y `src/controllers/notes.controller.js` | Prueba de integración `ok 4 - CRUD de notas`: El usuario Bob intenta leer la nota de Alice por ID y el sistema responde con `404 Not Found` impidiendo acceso y enumeración. |
| **A02: Security Misconfiguration** | Helmet habilitado con Content Security Policy (CSP), deshabilitación de cabecera `X-Powered-By`, cookies configuradas con `httpOnly`, `sameSite: 'lax'` (o `strict`), `NODE_ENV=production` en despliegue y supresión de stack traces al cliente. | `src/app.js` y `src/middlewares/error.middleware.js` | Escaneo de cabeceras HTTP que devuelve HSTS, X-Content-Type-Options: nosniff y ausencia total de la cabecera X-Powered-By. |
| **A03: Software Supply Chain Failures** | Archivo `package-lock.json` versionado y estricto; pipeline CI configurado para ejecutar `npm ci` y `npm audit --audit-level=high`. Dependencias fijadas y reducidas al mínimo esencial. | `.github/workflows/ci.yml` y `package.json` | Ejecución limpia de `npm audit` reportando 0 vulnerabilidades altas o críticas en dependencias de producción. |
| **A04: Cryptographic Failures** | Contraseñas hasheadas exclusivamente con **Argon2id** (`memoryCost: 19456`, `timeCost: 2`). Notas y datos sensibles cifrados con **AES-256-GCM** con IV de 12 bytes aleatorio único y authTag de 16 bytes. Claves fuera del repositorio. | `src/services/crypto.service.js` y `src/models/Note.js` | En base de datos, el contenido se almacena como `iv.tag.data` en base64 y el hash de contraseña inicia con `$argon2id$v=19$m=19456...`. Pruebas en `tests/crypto.test.js`. |
| **A05: Injection (incluye XSS)** | Consultas 100% parametrizadas a través del ORM Sequelize (impide SQL Injection). Validación estricta de datos de entrada mediante esquemas **Zod** antes de tocar base de datos. Escape HTML en interfaz web y CSP. | `src/schemas/index.js` y `public/index.html` (función `escapeHtml`) | Inyecciones tipo `' OR 1=1 --` son rechazadas por validación de tipo de datos o tratadas como literales seguros. Scripts `<script>alert(1)</script>` son neutralizados y escapados. |
| **A06: Insecure Design** | Modelo de amenazas documentado (STRIDE / DFD). Límites de negocio (tamaño máximo de notas 50 KB, límite de intentos de acceso, expiración de tokens en 15 minutos). | Tabla STRIDE (Sección 2 de este informe) y `src/middlewares/rateLimiters.js` | Casos de abuso probados: payloads superiores a 50 KB son rechazados por Express body-parser con código 413. |
| **A07: Authentication Failures** | Rate limiting estricto con `express-rate-limit` (5 intentos en 10 min). Respuestas genéricas en login y recuperación de contraseña para evitar enumeración. Regeneración de ID de sesión (`req.session.regenerate()`) para mitigar *Session Fixation*. | `src/middlewares/rateLimiters.js` y `src/controllers/auth.controller.js` | Prueba de fuerza bruta: Al 6to intento fallido consecutivo, la API responde inmediatamente con `HTTP 429 Too Many Requests`. |
| **A08: Software or Data Integrity Failures** | No se deserializan objetos no confiables (evita `node-serialize`). Tokens de recuperación protegidos con hash SHA-256 en BD. Pipeline CI que valida integridad de pruebas antes de cualquier actualización. | `src/controllers/auth.controller.js` y `.github/workflows/ci.yml` | Si se altera el archivo `package-lock.json` o falla una prueba, el pipeline de CI bloquea el despliegue automáticamente. |
| **A09: Security Logging and Alerting Failures** | Registro estructurado con **Pino** redactando automáticamente passwords y tokens. Persistencia en tabla `audit_logs` registrando IP, User-Agent, acción y estado. Visor de auditoría para administradores. | `src/services/audit.service.js`, `src/config/logger.js` y modelo `AuditLog` | Registros en formato JSON con campos `password` omitidos y panel `/api/admin/audit-logs` accesible únicamente por administradores. |
| **A10: Mishandling of Exceptional Conditions** | Middleware centralizado de errores (`errorHandler`). Manejo explícito de eventos del proceso `unhandledRejection` y `uncaughtException`. Principio *Fail Closed* (fallar de forma segura cerrando conexiones). Timeouts en pool de BD. | `src/middlewares/error.middleware.js` y `src/server.js` | Forzado de error interno: el cliente recibe `{ "status": "error", "message": "Ha ocurrido un error interno en el servidor." }` sin stack traces, mientras el error completo queda en el log seguro. |

---

## 2. Modelo de Amenazas (STRIDE) - Requisito A06

Para dar cumplimiento formal al requisito de **Diseño Seguro (A06)**, se modeló el flujo de datos y las amenazas del sistema SecureVault mediante la metodología STRIDE:

```
[ Usuario / Atacante ] ──(1. Credenciales / Notas)──> [ Express Router + Zod ]
                                                              │
                                                        (2. Rate Limit)
                                                              │
                                                    [ Auth & RBAC Middleware ]
                                                              │
                                                    [ Crypto Service (AES/Argon2) ]
                                                              │
                                                        (3. SQL Parametrizado)
                                                              │
                                                   [ PostgreSQL / SQLite BD ]
```

| Categoría STRIDE | Amenaza Identificada | Componente Afectado | Mitigación Implementada en SecureVault |
|---|---|---|---|
| **S**poofing (Suplantación) | Un atacante suplanta la identidad de un usuario adivinando contraseñas débiles o reutilizando sesiones interceptadas. | Autenticación y Sesiones (`/api/auth/login`) | Política estricta de contraseñas con Zod (mínimo 12 caracteres, mayúscula, minúscula, número y símbolo), hash con Argon2id, regeneración de sesión al autenticar y cookies HttpOnly. |
| **T**ampering (Manipulación) | Un atacante modifica el contenido de las notas directamente en la base de datos o en tránsito. | Datos de Notas y Perfil (`notes`, `users`) | Cifrado autenticado **AES-256-GCM**: Si se altera un solo bit en la base de datos, el cálculo del `authTag` de 16 bytes falla y se rechaza la lectura; TLS obligatorio en tránsito. |
| **R**epudiation (Repudio) | Un usuario realiza una acción maliciosa (borrado masivo o escalada de rol) y niega haberlo hecho. | Auditoría y Operaciones Administrativas | Tabla `audit_logs` inmutable donde se almacena cada evento crítico junto con la dirección IP, User-Agent, User ID y marca de tiempo ISO. |
| **I**nformation Disclosure (Fuga de Información) | Robo o copia no autorizada de la base de datos expone datos privados y notas confidenciales. | Base de Datos PostgreSQL | El contenido de todas las notas y el dato sensible del perfil se almacenan cifrados con AES-256. El dato sensible se muestra enmascarado (`***-***-1234`). El endpoint `/health` no revela versiones. |
| **D**enial of Service (Denegación de Servicio) | Un atacante satura el endpoint de login o envía cargas JSON gigantes para agotar la CPU/memoria. | Servidor Express / Proceso Node.js | `express-rate-limit` (límite estricto en login y reseteo), limitación de tamaño del body a 50 KB (`express.json({ limit: '50kb' })`) y timeouts en pool de base de datos. |
| **E**levation of Privilege (Escalada de Privilegios) | Un usuario normal intenta invocar endpoints del panel de administración (`/api/admin/*`). | Control de Acceso (RBAC) | Middleware `requireAdmin` que valida la sesión en el servidor y comprueba el rol inmutable en sesión. Cualquier intento genera una alerta `WARNING` en la bitácora. |

---

## 3. Decisiones Criptográficas y Preguntas de Análisis

### Distinción entre Hash y Cifrado
- **Hash con Argon2id (Irreversible):** Empleado exclusivamente para contraseñas. Nunca deben ser recuperables en texto plano. Con un costo de memoria de 19 MiB y 2 iteraciones, mitiga ataques masivos por tablas arcoíris y hardware acelerado (GPU/ASIC).
- **Cifrado Autenticado con AES-256-GCM (Reversible con llave):** Empleado para el contenido de las notas y datos confidenciales del perfil. Es indispensable que el usuario legítimo pueda volver a leer su nota original, pero con la garantía de que cualquier alteración no autorizada sea detectada inmediatamente gracias al modo GCM (Galois/Counter Mode).
- **Hash Rápido con SHA-256 (Tokens de recuperación):** El token en sí es generado con 32 bytes de entropía pura (`crypto.randomBytes(32)`). Al tener alta entropía intrínseca, no requiere un hash lento; se guarda en BD únicamente su hash SHA-256, garantizando que un volcado no autorizado de la BD no permita tomar el control de cuentas.

### Preguntas de Análisis del Laboratorio:
1. **¿Qué ocurre con los datos si se pierde la llave (`DATA_ENCRYPTION_KEY`)?**  
   *Respuesta:* Dado que AES-256 es un algoritmo criptográfico computacionalmente irrompible sin conocer la clave secreta, **la pérdida irrecuperable de la llave implica la pérdida permanente e irreversible de todos los datos cifrados** (notas y datos sensibles de perfil). Ningún administrador ni procedimiento técnico podría descifrarlos. Por esta razón, en producción la clave debe estar respaldada en un Key Management Service (KMS) seguro con políticas de retención y control de acceso estricto.
2. **¿Cómo rotarían la llave sin perder la información existente?**  
   *Respuesta:* Para rotar llaves sin interrupción del servicio ni pérdida de información se debe implementar un esquema de **versionado de llaves** (Key Versioning):
   - Cada registro cifrado en la base de datos almacena un metadato indicando la versión de la llave con la que fue cifrado (ej. `v1.iv.tag.data`).
   - El sistema mantiene en su gestor de secretos la llave anterior (`KEY_V1`) y la nueva llave activa (`KEY_V2`).
   - Se ejecuta un script en segundo plano (o proceso de migración diferido) que lee los registros con `v1`, los descifra usando `KEY_V1`, los recifra inmediatamente con la nueva `KEY_V2` y actualiza la versión en la base de datos.
   - Una vez que todos los registros han sido migrados a `KEY_V2`, la clave `KEY_V1` puede ser dada de baja de manera segura.

---

## 4. Riesgos Residuales

1. **Compromiso del Host / Servidor en Producción:** Si un atacante obtiene acceso root a la memoria del proceso Node.js, podría extraer la clave `DATA_ENCRYPTION_KEY` temporalmente residente en RAM. Se mitiga manteniendo el sistema operativo endurecido y delegando la custodia de llaves en módulos HSM / KMS dedicados.
2. **Agotamiento de Almacenamiento en Auditoría:** Un volumen masivo de intentos fallidos podría llenar la tabla `audit_logs`. Se recomienda configurar una política de purga o archivado automático en almacenamiento frío (S3/Glacier) para registros con más de 90 días de antigüedad.
