import crypto from 'node:crypto';
import { createProjectRepository } from '../repositories/project.repository.js';
import { HttpError, validateCreateProjectInput, validateUpdateProjectInput, validateUuid } from '../utils/validation.js';

function mapProjectSummary(row) {
  if (!row) return null;
  const toIso = (val) => (val instanceof Date ? val.toISOString() : val || null);

  return {
    id: row.id,
    name: row.name,
    description: row.description ?? null,
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
    totalScans: Number(row.scan_count ?? 0),
    latestScanStatus: row.latest_scan_status ?? null,
    latestScanAt: toIso(row.latest_scan_at),
    latestScanId: row.latest_scan_id ?? null,
  };
}

function mapProjectDetail(row) {
  const base = mapProjectSummary(row);
  if (!base) return null;
  const toIso = (val) => (val instanceof Date ? val.toISOString() : val || null);

  base.latestScan = row.latest_scan_id
    ? {
        id: row.latest_scan_id,
        status: row.latest_scan_status,
        componentCount: Number(row.latest_component_count ?? 0),
        vulnerabilityCount: Number(row.latest_vulnerability_count ?? 0),
        anomalyCount: Number(row.latest_anomaly_count ?? 0),
        createdAt: toIso(row.latest_scan_at),
        completedAt: toIso(row.latest_completed_at),
      }
    : null;

  return base;
}

/**
 * Service encapsulating project CRUD and strict per-user ownership validation.
 *
 * @param {object} deps
 * @param {import('pg').Pool} deps.pool
 */
export function createProjectService({ pool }) {
  if (!pool) throw new Error('PostgreSQL pool is required for project service.');
  const projectRepo = createProjectRepository(pool);

  async function createProject(userId, payload) {
    const { name, description } = validateCreateProjectInput(payload);
    const id = crypto.randomUUID();
    const now = new Date().toISOString();

    const row = await projectRepo.createProject({
      id,
      userId,
      name,
      description,
      createdAt: now,
      updatedAt: now,
    });

    return {
      id: row.id,
      name: row.name,
      description: row.description ?? null,
      createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : row.created_at,
      updatedAt: row.updated_at instanceof Date ? row.updated_at.toISOString() : row.updated_at,
      totalScans: 0,
      latestScanStatus: null,
      latestScanAt: null,
    };
  }

  async function listProjects(userId) {
    const rows = await projectRepo.listByUser(userId);
    return rows.map(mapProjectSummary);
  }

  async function getProjectForUser(userId, rawProjectId) {
    const projectId = validateUuid(rawProjectId, 'projectId');
    const row = await projectRepo.findByIdAndUser(projectId, userId);
    if (!row) {
      throw new HttpError(404, 'Project not found.', 'PROJECT_NOT_FOUND');
    }
    return mapProjectDetail(row);
  }

  async function updateProject(userId, rawProjectId, payload) {
    const projectId = validateUuid(rawProjectId, 'projectId');
    const updates = validateUpdateProjectInput(payload);

    const row = await projectRepo.updateByIdAndUser(projectId, userId, {
      ...updates,
      updatedAt: new Date().toISOString(),
    });
    if (!row) {
      throw new HttpError(404, 'Project not found.', 'PROJECT_NOT_FOUND');
    }

    return await getProjectForUser(userId, row.id);
  }

  async function deleteProject(userId, rawProjectId) {
    const projectId = validateUuid(rawProjectId, 'projectId');
    const deleted = await projectRepo.deleteByIdAndUser(projectId, userId);
    if (!deleted) {
      throw new HttpError(404, 'Project not found.', 'PROJECT_NOT_FOUND');
    }
    return { deleted: true, id: projectId };
  }

  return {
    createProject,
    listProjects,
    getProjectForUser,
    updateProject,
    deleteProject,
  };
}
