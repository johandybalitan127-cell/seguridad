export function validate(schema, source = 'body') {
  return (req, res, next) => {
    const dataToValidate = req[source];
    const result = schema.safeParse(dataToValidate);

    if (!result.success) {
      const formattedErrors = result.error.errors.map((err) => ({
        field: err.path.join('.'),
        message: err.message
      }));

      return res.status(400).json({
        status: 'fail',
        message: 'Validación de datos fallida',
        errors: formattedErrors
      });
    }

    // Asignamos la información parseada y sanitizada
    req[source] = result.data;
    next();
  };
}
