import app, { sessionStore } from './app.js';
import { sequelize } from './config/database.js';
import { env } from './config/env.js';
import { logger } from './config/logger.js';
import { User } from './models/index.js';
import { hashPassword, encryptAESGCM } from './services/crypto.service.js';

async function bootstrap() {
  try {
    logger.info('Iniciando conexión con la base de datos...');
    await sequelize.authenticate();
    logger.info('Conexión con la base de datos establecida exitosamente.');

    // Sincronizar modelos y tabla de sesiones
    await sequelize.sync({ alter: false });
    await sessionStore.sync();
    logger.info('Modelos y almacén de sesiones sincronizados.');

    // Crear usuario administrador por defecto si no existe ningún admin
    const adminExists = await User.findOne({ where: { role: 'admin' } });
    if (!adminExists) {
      const defaultAdminPass = 'Admin#Secure2026!';
      const passwordHash = await hashPassword(defaultAdminPass);

      const adminUser = await User.create({
        name: 'Super Admin',
        email: 'admin@securevault.local',
        passwordHash,
        role: 'admin'
      });

      adminUser.encryptedSensitiveProfileData = encryptAESGCM('DNI-ADMIN-0001-CLASSIFIED', adminUser.id);
      await adminUser.save();

      logger.info('🛡️ Usuario Administrador inicial creado por defecto: admin@securevault.local / Admin#Secure2026!');
    }

    const server = app.listen(env.PORT, () => {
      logger.info(`🚀 Servidor SecureVault corriendo en ${env.APP_URL} en modo ${env.NODE_ENV}`);
    });

    // Graceful shutdown
    const shutdown = async (signal) => {
      logger.info(`Recibida señal ${signal}. Cerrando servidor gracefulmente...`);
      server.close(async () => {
        logger.info('Servidor HTTP cerrado.');
        await sequelize.close();
        logger.info('Conexión a BD finalizada.');
        process.exit(0);
      });
    };

    process.on('SIGTERM', () => shutdown('SIGTERM'));
    process.on('SIGINT', () => shutdown('SIGINT'));

    // OWASP A10: Manejo seguro de condiciones excepcionales y promesas no capturadas
    process.on('unhandledRejection', (reason, promise) => {
      logger.error({ reason }, 'Unhandled Rejection detectado en el proceso');
    });

    process.on('uncaughtException', (error) => {
      logger.fatal({ err: error }, 'Uncaught Exception crítica. Finalizando proceso...');
      process.exit(1);
    });

  } catch (error) {
    logger.fatal({ err: error }, 'Fallo fatal al inicializar la aplicación');
    process.exit(1);
  }
}

bootstrap();
