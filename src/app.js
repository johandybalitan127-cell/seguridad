import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import session from 'express-session';
import ConnectSessionSequelize from 'connect-session-sequelize';
import { sequelize } from './config/database.js';
import { env } from './config/env.js';
import { globalLimiter } from './middlewares/rateLimiters.js';
import { errorHandler } from './middlewares/error.middleware.js';

import authRoutes from './routes/auth.routes.js';
import userRoutes from './routes/user.routes.js';
import notesRoutes from './routes/notes.routes.js';
import adminRoutes from './routes/admin.routes.js';
import healthRoutes from './routes/health.routes.js';

const app = express();

// Requisito Sección 6: Para proxies inversos / PaaS en producción (Render, Railway, Nginx)
app.set('trust proxy', 1);

// Configuración de almacenamiento persistente de sesiones en la BD
const SequelizeStore = ConnectSessionSequelize(session.Store);
export const sessionStore = new SequelizeStore({
  db: sequelize,
  tableName: 'sessions',
  checkExpirationInterval: 15 * 60 * 1000, // Limpiar sesiones expiradas cada 15 min
  expiration: 24 * 60 * 60 * 1000 // 24 horas de vigencia
});

// OWASP A05: Helmet para cabeceras HTTP seguras
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'"],
        scriptSrcAttr: ["'unsafe-inline'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", "data:"],
        connectSrc: ["'self'"]
      }
    }
  })
);

// CORS controlado
app.use(cors({
  origin: env.APP_URL,
  credentials: true
}));

// Deshabilitar cabecera que expone el framework
app.disable('x-powered-by');

// Parsers JSON con límite de tamaño para mitigar DoS por payload gigante
app.use(express.json({ limit: '50kb' }));
app.use(express.urlencoded({ extended: false, limit: '50kb' }));

// Limitador global de tasa
app.use(globalLimiter);

// Configuración segura de cookies de sesión (OWASP A07 / A05)
app.use(
  session({
    secret: env.SESSION_SECRET,
    store: sessionStore,
    resave: false,
    saveUninitialized: false,
    name: 'vault_sid', // Nombre estándar de cookie para HTTP (los navegadores rechazan el prefijo __Secure- si no es HTTPS)
    cookie: {
      httpOnly: true, // Mitiga robo por XSS
      secure: env.NODE_ENV === 'production', // Requiere HTTPS solo en prod
      sameSite: 'lax', // Lax permite compatibilidad fluida con navegación local
      maxAge: 24 * 60 * 60 * 1000 // 24 horas
    }
  })
);

// Health check público (Funcionalidad 9)
app.use('/', healthRoutes);

// Servir interfaz web estática
app.use(express.static('public'));

// Rutas de la API
app.use('/api/auth', authRoutes);
app.use('/api/user', userRoutes);
app.use('/api/notes', notesRoutes);
app.use('/api/admin', adminRoutes);

// Manejo de rutas no encontradas (404)
app.use((req, res) => {
  res.status(404).json({
    status: 'fail',
    message: 'Recurso no encontrado'
  });
});

// Middleware centralizado de errores
app.use(errorHandler);

export default app;
