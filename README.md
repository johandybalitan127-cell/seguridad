# SecureVault: Sistema Seguro en Node.js 🛡️

SecureVault es una aplicación web backend construida con arquitectura limpia en Node.js, Express y Sequelize, diseñada para almacenar notas privadas y datos sensibles bajo los estándares más exigentes de ciberseguridad y alineada con **OWASP Top 10**.

---

## 🛠️ Tecnologías y Módulos de Seguridad

- **Node.js (LTS)** y **Express.js**.
- **JavaScript (ES Modules)**.
- **PostgreSQL / Sequelize ORM**: Prevención contra SQL Injection mediante queries parametrizadas.
- **Argon2id** (`argon2`): Algoritmo ganador del Password Hashing Competition con 64 MB de memoria y 3 iteraciones para mitigar ataques por GPU/ASIC.
- **Cifrado Autenticado AES-256-GCM** (`node:crypto`): Cifrado simétrico de datos sensibles (notas y perfil) con vector de inicialización único (IV de 96 bits) y Tag de autenticación (128 bits), impidiendo cualquier manipulación de datos en reposo.
- **Helmet**: Cabeceras de protección HTTP (CSP, HSTS, X-Content-Type-Options, etc.).
- **Express Rate Limit**: Protección anti-fuerza bruta y mitigación de DoS.
- **Zod**: Validación estricta y tipado de esquemas en tiempo de ejecución.
- **Pino**: Logging de seguridad estructurado en formato JSON con sanitización automática de datos sensibles.
- **Express-Session + Sequelize Store**: Sesiones persistentes con cookies protegidas (`httpOnly`, `sameSite: 'strict'`, `name: '__Secure-vault-sid'`).

---

## 🚀 Puesta en Marcha

### 1. Variables de entorno

Copia el archivo `.env.example` a `.env`:

```bash
cp .env.example .env
```

### 2. Base de Datos

#### Opción A: PostgreSQL con Docker (Recomendado)
```bash
docker compose up -d
```

#### Opción B: Modo SQLite Local (Para pruebas rápidas sin Docker)
En tu `.env`, establece:
```env
USE_SQLITE=true
```

### 3. Instalar dependencias y arrancar

```bash
npm install
npm run dev
```

El servidor estará disponible en `http://localhost:3000`.

---

## 🧪 Ejecución de Pruebas

Se incluye una suite de pruebas unitarias y de integración que verifica los 9 requisitos funcionales y de seguridad:

```bash
npm test
```

---

## 📋 Catálogo de Endpoints

### 🩺 Health Check
- `GET /health`: Estado del sistema sin filtrar versiones, memoria ni variables de entorno.

### 🔐 Autenticación
- `POST /api/auth/register`: Registro con nombre, email, contraseña segura y dato sensible opcional.
- `POST /api/auth/login`: Inicio de sesión seguro con regeneración de sesión.
- `POST /api/auth/logout`: Destrucción segura de sesión y cookie.
- `POST /api/auth/forgot-password`: Generación de token aleatorio de un solo uso (15 minutos).
- `POST /api/auth/reset-password`: Consumo y verificación del token para cambio de contraseña.

### 👤 Perfil de Usuario
- `GET /api/user/profile`: Datos del usuario con dato sensible descifrado en memoria.
- `PATCH /api/user/profile`: Actualización de perfil y cifrado del dato sensible en base de datos.

### 📝 Notas Privadas Cifradas (CRUD con control IDOR)
- `GET /api/notes`: Lista sólo las notas del usuario en sesión.
- `GET /api/notes/:id`: Obtiene y descifra una nota específica (bloqueado para otros usuarios).
- `POST /api/notes`: Crea y cifra con AES-256-GCM una nueva nota.
- `PUT /api/notes/:id`: Actualiza y recifra una nota.
- `DELETE /api/notes/:id`: Elimina la nota.

### 🛡️ Panel de Administración (Requiere rol `admin`)
- `GET /api/admin/users`: Listado de todos los usuarios registrados.
- `GET /api/admin/audit-logs`: Bitácora paginada de auditoría y eventos de seguridad.
- `PATCH /api/admin/users/:id/role`: Promover o degradar roles (`user` / `admin`).

---

## 🔐 Matriz de Mitigaciones OWASP Top 10

| Vulnerabilidad OWASP | Mecanismo Implementado en SecureVault |
|---|---|
| **A01: Broken Access Control** | Control de roles RBAC (`requireAuth`, `requireAdmin`) y validación obligatoria de `userId` en cada consulta de notas para evitar vulnerabilidades IDOR. |
| **A02: Cryptographic Failures** | Hasheo de contraseñas con **Argon2id**. Cifrado de notas y datos sensibles con **AES-256-GCM** (con IV único y authTag de 16 bytes). Tokens de un solo uso generados con `crypto.randomBytes(32)` y almacenados hasheados con SHA-256. |
| **A03: Injection** | Consultas preparadas/parametrizadas a través del ORM Sequelize y validación de entrada estricta con **Zod**. |
| **A04: Insecure Design** | Rate limiting diferenciado en login y reset de contraseña. Tokens de restablecimiento con caducidad corta (15 min) y descarte inmediato tras su uso. Respuestas genéricas en recuperación de contraseña para evitar enumeración de usuarios. |
| **A05: Security Misconfiguration** | Cabeceras de seguridad con **Helmet**, deshabilitación de `x-powered-by`, cookies de sesión seguras (`httpOnly`, `sameSite: strict`). Endpoint `/health` con revelación mínima de información. |
| **A07: Identification and Authentication Failures** | Regeneración de sesión (`req.session.regenerate`) al hacer login para prevenir *Session Fixation*. Almacenamiento seguro en base de datos (`connect-session-sequelize`). |
| **A09: Security Logging and Monitoring Failures** | Bitácora en tiempo real con **Pino** con filtro de campos sensibles (`redact`), y persistencia auditable en la tabla `audit_logs` (registrando IP, User-Agent, acción y timestamp). |
