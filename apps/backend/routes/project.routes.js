import express from 'express';

/**
 * Mounts authenticated project management CRUD routes under `/api/projects`.
 *
 * @param {object} deps
 * @param {ReturnType<import('../controllers/project.controller.js').createProjectController>} deps.projectController
 * @param {Function} deps.requireAuth
 */
export function createProjectRoutes({ projectController, requireAuth }) {
  const router = express.Router();

  router.use(requireAuth);

  router.post('/', projectController.create);
  router.get('/', projectController.list);
  router.get('/:projectId', projectController.getOne);
  router.patch('/:projectId', projectController.update);
  router.delete('/:projectId', projectController.remove);

  return router;
}
