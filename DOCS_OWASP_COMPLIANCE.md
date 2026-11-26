# Informe de Cumplimiento de Ciberseguridad: OWASP Top 10

**Proyecto:** SecureVault  
**Arquitectura:** Node.js (LTS), Express, Sequelize, Argon2id, AES-256-GCM  

---

## 1. A01:2021 / A01:2025 - Broken Access Control (Control de Acceso Deficiente)

### Riesgo
Usuarios no autorizados accediendo a recursos ajenos (IDOR) o escalando privilegios a funciones administrativas.

### Mitigación en SecureVault
- **RBAC Estricto**: Se definieron dos roles (`user` y `admin`). En los endpoints del panel de administración (`/api/admin/*`) se aplica el middleware `requireAdmin`, verificando la sesión activa del usuario.
- **Prevención IDOR**: En el CRUD de notas privadas, toda consulta a la base de datos incluye obligatoriamente la cláusula `where: { id, userId: req.session.userId }`. Ningún usuario puede deducir o consultar el UUID de otro usuario para acceder a sus notas privadas.

---

## 2. A02:2021 / A02:2025 - Cryptographic Failures (Fallos Criptográficos)

### Riesgo
Almacenamiento de contraseñas con algoritmos débiles (MD5, SHA1) o almacenamiento de información sensible en texto plano en la base de datos.

### Mitigación en SecureVault
- **Hash de Contraseñas con Argon2id**: Se utiliza el algoritmo ganador del Password Hashing Competition (`argon2id`) con 64 MB de costo de memoria (`memoryCost: 65536`) y 3 iteraciones de tiempo, haciendo computacionalmente inviables los ataques por fuerza bruta basados en GPU/ASIC.
- **Cifrado Simétrico Autenticado (AES-256-GCM)**: Se utiliza el estándar NIST AEAD mediante el módulo nativo `node:crypto`. Se genera un IV único aleatorio de 96 bits por cada registro cifrado y un tag de autenticación de 128 bits. Si un atacante modifica un solo bit del contenido cifrado en la base de datos, el descifrado falla inmediatamente por violación de integridad.
- **Datos Asociados Autenticados (AAD)**: Se enlaza el `userId` como AAD en el cifrado, garantizando que el texto cifrado no pueda ser trasplantado a otra fila o usuario.

---

## 3. A03:2021 / A03:2025 - Injection (Inyecciones SQL / NoSQL)

### Riesgo
Inyección de código malicioso o manipulación de queries a través de parámetros no sanitizados.

### Mitigación en SecureVault
- **Sequelize ORM y Consultas Parametrizadas**: No se concatena ningún string en sentencias SQL. Todas las consultas son procesadas mediante bindings y tipos estrictos de Sequelize.
- **Validación con Zod**: Todos los datos entrantes (`body`, `params`) son validados y transformados a nivel de esquema antes de que cualquier lógica de negocio o consulta a BD sea invocada.

---

## 4. A04:2021 / A04:2025 - Insecure Design (Diseño Inseguro)

### Riesgo
Flujos de recuperación de contraseña que permiten robo de cuentas, contraseñas débiles o falta de límites de intentos.

### Mitigación en SecureVault
- **Tokens de Recuperación Seguros de Un Solo Uso**: Se generan tokens criptográficos aleatorios de 32 bytes (`randomBytes(32)`). En la base de datos se almacena únicamente el hash SHA-256 del token, con caducidad de 15 minutos y marcado como consumido (`used: true`) tras su primer uso.
- **Anti-Enumeración de Cuentas**: El endpoint de recuperación de contraseña siempre responde con el mismo mensaje genérico exista o no el correo solicitado, evitando la fuga del directorio de usuarios.
- **Política de Contraseñas Fuerte**: Mínimo 12 caracteres, al menos 1 mayúscula, 1 minúscula, 1 número y 1 carácter especial.

---

## 5. A05:2021 / A05:2025 - Security Misconfiguration (Configuración de Seguridad Incorrecta)

### Riesgo
Exposición de cabeceras innecesarias, stack traces detallados en producción o endpoints de diagnóstico que revelan el entorno.

### Mitigación en SecureVault
- **Helmet**: Cabeceras de protección activadas por defecto (`Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Strict-Transport-Security`).
- **Ocultamiento de Tecnología**: `app.disable('x-powered-by')` previene el fingerprinting de Express.
- **Manejo Centralizado de Errores**: Nunca se retorna el stack trace al cliente en respuestas HTTP.
- **Health Check Seguro (`GET /health`)**: Expone únicamente `{ status: "healthy", timestamp: ... }`, evitando exponer versiones de Node, memoria o configuraciones internas.

---

## 6. A07:2021 / A07:2025 - Identification and Authentication Failures (Fallos de Identificación y Autenticación)

### Riesgo
Fuerza bruta contra credenciales y secuestro de sesiones (*Session Fixation*).

### Mitigación en SecureVault
- **Express-Rate-Limit**: Limitador de tasa estricto (5 intentos cada 10 minutos) en los endpoints sensibles de autenticación (`/api/auth/login`, `/api/auth/forgot-password`).
- **Regeneración de Sesión**: `req.session.regenerate()` tras cada inicio de sesión exitoso.
- **Cookies de Sesión Endurecidas**: Banderas `httpOnly: true` (inmune a robo mediante XSS), `sameSite: 'strict'` (protección contra CSRF) y `maxAge: 24h`.

---

## 7. A09:2021 / A09:2025 - Security Logging and Monitoring Failures (Fallos en Registro y Monitoreo de Seguridad)

### Riesgo
Eventos sospechosos o brechas que no quedan registrados, o logs que filtran credenciales confidenciales.

### Mitigación en SecureVault
- **Pino con Redacción Automática**: Se enmascaran campos sensibles como contraseñas, tokens y encabezados `Authorization` o `Cookie` para evitar su persistencia en registros de texto.
- **Bitácora de Auditoría en Base de Datos (`AuditLog`)**: Se registran de manera persistente eventos clave (inicios de sesión exitosos y fallidos, generación de tokens de restablecimiento, creación/borrado de notas e intentos no autorizados de acceso administrativo) junto con la dirección IP y el agente de usuario para fines de análisis forense.
