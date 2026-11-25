/**
 * Funcionalidad 9: Endpoint GET /health sin revelar información interna
 * OWASP A05: Security Misconfiguration - Prevenir Information Disclosure
 */
export function getHealth(req, res) {
  // Retorna únicamente confirmación de operatividad y timestamp
  // Sin exponer versión de node, memoria, stack ni variables de entorno
  res.status(200).json({
    status: 'healthy',
    timestamp: new Date().toISOString()
  });
}
