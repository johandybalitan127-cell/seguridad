import { Router } from 'express';
import { getNotes, getNoteById, createNote, updateNote, deleteNote } from '../controllers/notes.controller.js';
import { requireAuth } from '../middlewares/auth.middleware.js';
import { validate } from '../middlewares/validate.middleware.js';
import { createNoteSchema, updateNoteSchema } from '../schemas/index.js';

const router = Router();

// Todas las operaciones de notas requieren estar autenticado
router.use(requireAuth);

router.get('/', getNotes);
router.get('/:id', getNoteById);
router.post('/', validate(createNoteSchema), createNote);
router.put('/:id', validate(updateNoteSchema), updateNote);
router.delete('/:id', deleteNote);

export default router;
