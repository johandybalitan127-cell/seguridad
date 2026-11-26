import { sequelize } from '../src/config/database.js';
import { User, Note } from '../src/models/index.js';
import { hashPassword, encryptAESGCM } from '../src/services/crypto.service.js';

async function seed() {
  console.log('🌱 Inicializando datos de prueba (Seed)...');
  await sequelize.sync({ force: true });

  // 1. Crear Administrador
  const adminPass = await hashPassword('Admin#Secure2026!');
  const admin = await User.create({
    name: 'Administrador del Sistema',
    email: 'admin@securevault.local',
    passwordHash: adminPass,
    role: 'admin'
  });
  admin.encryptedSensitiveProfileData = encryptAESGCM('DNI-ADMIN-007-CLASSIFIED', admin.id);
  await admin.save();
  console.log('✅ Admin creado: admin@securevault.local / Admin#Secure2026!');

  // 2. Crear Usuario Estándar 1
  const user1Pass = await hashPassword('User1#PassSecure2026!');
  const user1 = await User.create({
    name: 'Alice Johnson',
    email: 'alice@securevault.local',
    passwordHash: user1Pass,
    role: 'user'
  });
  user1.encryptedSensitiveProfileData = encryptAESGCM('PASSPORT-US-99887766', user1.id);
  await user1.save();

  // Notas para Alice
  await Note.create({
    title: 'Claves de Billetera Fría',
    encryptedContent: encryptAESGCM('Frase semilla: abandon amount liar what adapt canyon luck matrix', user1.id),
    userId: user1.id
  });
  await Note.create({
    title: 'PIN de Caja Fuerte',
    encryptedContent: encryptAESGCM('Código: 9841-B (Ubicada en despacho)', user1.id),
    userId: user1.id
  });
  console.log('✅ Usuario Alice creado: alice@securevault.local / User1#PassSecure2026! (con 2 notas cifradas)');

  // 3. Crear Usuario Estándar 2
  const user2Pass = await hashPassword('User2#PassSecure2026!');
  const user2 = await User.create({
    name: 'Bob Smith',
    email: 'bob@securevault.local',
    passwordHash: user2Pass,
    role: 'user'
  });
  user2.encryptedSensitiveProfileData = encryptAESGCM('ID-ES-12345678Z', user2.id);
  await user2.save();

  await Note.create({
    title: 'Contraseña de Servidor VPN',
    encryptedContent: encryptAESGCM('Server: vpn.corp.internal | Key: X9#fK92!zQ', user2.id),
    userId: user2.id
  });
  console.log('✅ Usuario Bob creado: bob@securevault.local / User2#PassSecure2026! (con 1 nota cifrada)');

  console.log('\n🎉 Datos sembrados exitosamente. Puedes iniciar con: npm run dev\n');
  process.exit(0);
}

seed().catch(err => {
  console.error('❌ Error al sembrar datos:', err);
  process.exit(1);
});
