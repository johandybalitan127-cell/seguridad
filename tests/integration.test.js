import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import app, { sessionStore } from '../src/app.js';
import { sequelize } from '../src/config/database.js';
import { User, Note, AuditLog } from '../src/models/index.js';

let server;
let baseUrl;

// Helper simple para manejar peticiones y mantener cookies de sesión entre llamadas
async function request(path, options = {}, cookie = null) {
  const url = `${baseUrl}${path}`;
  const headers = {
    'Content-Type': 'application/json',
    ...(cookie ? { Cookie: cookie } : {}),
    ...(options.headers || {})
  };

  const response = await fetch(url, {
    ...options,
    headers,
    body: options.body ? JSON.stringify(options.body) : undefined
  });

  const resCookie = response.headers.get('set-cookie');
  let data;
  try {
    data = await response.json();
  } catch {
    data = null;
  }

  return {
    status: response.status,
    headers: response.headers,
    cookie: resCookie ? resCookie.split(';')[0] : cookie,
    data
  };
}

describe('SecureVault - Suite Integral de Integración y Seguridad OWASP', () => {
  before(async () => {
    // Sincronizar BD en memoria/local para el test
    await sequelize.sync({ force: true });
    await sessionStore.sync();

    // Arrancar servidor en puerto dinámico
    await new Promise((resolve) => {
      server = app.listen(0, () => {
        const port = server.address().port;
        baseUrl = `http://127.0.0.1:${port}`;
        resolve();
      });
    });
  });

  after(async () => {
    if (server) await new Promise((resolve) => server.close(resolve));
    await sequelize.close();
  });

  test('Funcionalidad 9: GET /health no debe filtrar información interna', async () => {
    const res = await request('/health', { method: 'GET' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.data.status, 'healthy');
    assert.ok(res.data.timestamp);
    assert.strictEqual(res.data.process, undefined, 'No debe filtrar process');
    assert.strictEqual(res.data.env, undefined, 'No debe filtrar variables de entorno');
  });

  test('Funcionalidad 1 y 6: Registro de usuario y almacenamiento de dato sensible cifrado', async () => {
    const res = await request('/api/auth/register', {
      method: 'POST',
      body: {
        name: 'Alice Cripto',
        email: 'alice@securevault.local',
        password: 'PasswordSuperSecure123!',
        sensitiveProfileData: 'PASSPORT-ES-987654321'
      }
    });

    assert.strictEqual(res.status, 201);
    assert.strictEqual(res.data.status, 'success');
    assert.strictEqual(res.data.data.user.email, 'alice@securevault.local');
    assert.strictEqual(res.data.data.user.sensitiveProfileData, 'PASSPORT-ES-987654321');

    // Verificar en BD que el dato sensible está cifrado y NO en texto plano
    const userInDb = await User.findOne({ where: { email: 'alice@securevault.local' } });
    assert.ok(userInDb.encryptedSensitiveProfileData.includes(':'), 'Debe estar en formato iv:authTag:cipher');
    assert.ok(!userInDb.encryptedSensitiveProfileData.includes('PASSPORT-ES-987654321'), 'El texto plano no debe estar en BD');
  });

  test('Funcionalidad 2: Inicio de sesión seguro con sesión y cookie httpOnly', async () => {
    const res = await request('/api/auth/login', {
      method: 'POST',
      body: {
        email: 'alice@securevault.local',
        password: 'PasswordSuperSecure123!'
      }
    });

    assert.strictEqual(res.status, 200);
    assert.ok(res.cookie, 'Debe establecer cookie de sesión');
    assert.ok(res.cookie.startsWith('vault_sid='), 'Debe usar el identificador de cookie configurado');
  });

  test('Funcionalidad 4 y 5: CRUD de notas privadas y almacenamiento cifrado AES-256-GCM', async () => {
    // 1. Iniciar sesión con Alice
    const loginRes = await request('/api/auth/login', {
      method: 'POST',
      body: {
        email: 'alice@securevault.local',
        password: 'PasswordSuperSecure123!'
      }
    });
    const aliceCookie = loginRes.cookie;

    // 2. Crear nota privada cifrada
    const createRes = await request('/api/notes', {
      method: 'POST',
      body: {
        title: 'Mi Clave Secreta de Billetera',
        content: 'Seed phrase: apple banana cherry dog elephant fish grape'
      }
    }, aliceCookie);

    assert.strictEqual(createRes.status, 201);
    const noteId = createRes.data.data.note.id;

    // Verificar que en base de datos el contenido esté cifrado
    const noteInDb = await Note.findByPk(noteId);
    assert.ok(!noteInDb.encryptedContent.includes('apple banana cherry'), 'El texto original no debe existir en BD');
    assert.ok(noteInDb.encryptedContent.includes(':'), 'Debe contener IV y AuthTag');

    // 3. Obtener notas (descifrado transparente para el propietario)
    const listRes = await request('/api/notes', { method: 'GET' }, aliceCookie);
    assert.strictEqual(listRes.status, 200);
    assert.strictEqual(listRes.data.data.notes.length, 1);
    assert.strictEqual(listRes.data.data.notes[0].content, 'Seed phrase: apple banana cherry dog elephant fish grape');

    // 4. Intentar acceder como otro usuario (Control de Acceso / Mitigación IDOR - OWASP A01)
    // Registrar segundo usuario (Bob)
    await request('/api/auth/register', {
      method: 'POST',
      body: {
        name: 'Bob Hacker',
        email: 'bob@securevault.local',
        password: 'PasswordSuperSecure123!'
      }
    });

    const bobLogin = await request('/api/auth/login', {
      method: 'POST',
      body: {
        email: 'bob@securevault.local',
        password: 'PasswordSuperSecure123!'
      }
    });

    const bobCookie = bobLogin.cookie;

    // Bob intenta ver la nota de Alice por ID
    const unauthorizedRes = await request(`/api/notes/${noteId}`, { method: 'GET' }, bobCookie);
    assert.strictEqual(unauthorizedRes.status, 404, 'Bob no debe poder ver ni saber de la existencia de la nota de Alice');
  });

  test('Funcionalidad 7: Recuperación de contraseña con token aleatorio de un solo uso', async () => {
    // 1. Solicitar token de recuperación
    const forgotRes = await request('/api/auth/forgot-password', {
      method: 'POST',
      body: { email: 'alice@securevault.local' }
    });

    assert.strictEqual(forgotRes.status, 200);
    const resetToken = forgotRes.data.resetToken;
    assert.ok(resetToken, 'Debe devolver el token para el flujo de test');

    // 2. Restablecer contraseña con el token
    const newPassword = 'NewAlicePasswordSecure2026!';
    const resetRes = await request('/api/auth/reset-password', {
      method: 'POST',
      body: {
        token: resetToken,
        newPassword
      }
    });
    assert.strictEqual(resetRes.status, 200);

    // 3. Intentar reutilizar el mismo token (debe fallar por ser de UN SOLO USO)
    const reuseRes = await request('/api/auth/reset-password', {
      method: 'POST',
      body: {
        token: resetToken,
        newPassword: 'AnotherPassword123!'
      }
    });
    assert.strictEqual(reuseRes.status, 400, 'El token ya utilizado debe ser rechazado');

    // 4. Iniciar sesión con la nueva contraseña
    const newLoginRes = await request('/api/auth/login', {
      method: 'POST',
      body: {
        email: 'alice@securevault.local',
        password: newPassword
      }
    });
    assert.strictEqual(newLoginRes.status, 200);
  });

  test('Funcionalidades 3 y 8: Panel de administración y bitácora de auditoría (RBAC)', async () => {
    // 1. Usuario normal (Bob) inicia sesión
    const bobLogin = await request('/api/auth/login', {
      method: 'POST',
      body: {
        email: 'bob@securevault.local',
        password: 'PasswordSuperSecure123!'
      }
    });

    // Bob intenta acceder al panel de admin sin tener rol admin -> 403 Forbidden
    const forbiddenUsers = await request('/api/admin/users', { method: 'GET' }, bobLogin.cookie);
    assert.strictEqual(forbiddenUsers.status, 403, 'Usuario común debe ser bloqueado con 403 Forbidden');

    // 2. Promover a Bob como admin en la base de datos
    await User.update({ role: 'admin' }, { where: { email: 'bob@securevault.local' } });

    // Bob vuelve a iniciar sesión para regenerar la sesión con el nuevo rol
    const adminLogin = await request('/api/auth/login', {
      method: 'POST',
      body: {
        email: 'bob@securevault.local',
        password: 'PasswordSuperSecure123!'
      }
    });

    // Admin accede al listado de usuarios
    const usersRes = await request('/api/admin/users', { method: 'GET' }, adminLogin.cookie);
    assert.strictEqual(usersRes.status, 200);
    assert.ok(usersRes.data.data.users.length >= 2);

    // Admin accede a la bitácora de auditoría (AuditLog)
    const logsRes = await request('/api/admin/audit-logs', { method: 'GET' }, adminLogin.cookie);
    assert.strictEqual(logsRes.status, 200);
    assert.ok(logsRes.data.data.logs.length > 0, 'Debe haber eventos de auditoría registrados');
  });
});
