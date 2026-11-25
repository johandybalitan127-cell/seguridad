import { logger } from '../config/logger.js';
import { env } from '../config/env.js';

export function errorHandler(err, req, res, next) {
  logger.error({
    err: {
      message: err.message,
      stack: env.NODE_ENV === 'development' ? err.stack : undefined
    },
    url: req.originalUrl,
    method: req.method
  }, 'Error no controlado capturado por el middleware global');

  // OWASP A05: No filtrar detalles internos ni stack traces al cliente en respuestas HTTP
  const statusCode = err.status || err.statusCode || 500;
  const message = statusCode === 500
    ? 'Ha ocurrido un error interno en el servidor.'
    : err.message;

  res.status(statusCode).json({
    status: 'error',
    message
  });
}
