/**
 * Express controller handlers for `/api/projects`.
 *
 * @param {object} deps
 * @param {ReturnType<import('../services/project.service.js').createProjectService>} deps.projectService
 */
export function createProjectController({ projectService }) {
  async function create(req, res) {
    const project = await projectService.createProject(req.user.id, req.body);
    return res.status(201).json({
      success: true,
      project,
    });
  }

  async function list(req, res) {
    const projects = await projectService.listProjects(req.user.id);
    return res.status(200).json({
      success: true,
      projects,
    });
  }

  async function getOne(req, res) {
    const project = await projectService.getProjectForUser(req.user.id, req.params.projectId);
    return res.status(200).json({
      success: true,
      project,
    });
  }

  async function update(req, res) {
    const project = await projectService.updateProject(req.user.id, req.params.projectId, req.body);
    return res.status(200).json({
      success: true,
      project,
    });
  }

  async function remove(req, res) {
    await projectService.deleteProject(req.user.id, req.params.projectId);
    return res.status(200).json({
      success: true,
      message: 'Project deleted successfully.',
    });
  }

  return {
    create,
    list,
    getOne,
    update,
    remove,
  };
}
