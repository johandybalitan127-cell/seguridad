import { Sequelize } from 'sequelize';
import { env } from './env.js';
import { logger } from './logger.js';

let sequelize;

if (env.USE_SQLITE) {
  logger.warn('⚠️ Utilizando SQLite para almacenamiento local de desarrollo.');
  sequelize = new Sequelize({
    dialect: 'sqlite',
    storage: './database.sqlite',
    logging: (msg) => logger.debug({ db: msg }, 'Sequelize Query')
  });
} else {
  sequelize = new Sequelize(env.DB_NAME, env.DB_USER, env.DB_PASSWORD, {
    host: env.DB_HOST,
    port: env.DB_PORT,
    dialect: 'postgres',
    logging: (msg) => logger.debug({ db: msg }, 'Sequelize Query'),
    pool: {
      max: 10,
      min: 0,
      acquire: 30000,
      idle: 10000
    }
  });
}

export { sequelize };
