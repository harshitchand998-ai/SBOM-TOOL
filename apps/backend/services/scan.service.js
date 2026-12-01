import crypto from 'node:crypto';
import { compareInventories, executeScan, generateReport, ScanStatus } from '@sbom-tool/engine';
import { createComparisonRepository } from '../repositories/comparison.repository.js';
import { createProjectRepository } from '../repositories/project.repository.js';
import { createScanRepository } from '../repositories/scan.repository.js';
import { sanitizeLogMessage } from '../utils/logSanitizer.js';
import {
  cleanupTempProject,
  materializeTempProject,
  redactFilesystemPaths,
  validateUploadedFiles,
} from '../utils/uploadSecurity.js';
import { HttpError, parsePagination, validateUuid } from '../utils/validation.js';

function toIso(val) {
  if (!val) return null;
  return val instanceof Date ? val.toISOString() : String(val);
}

function mapScanRecord(row) {
  if (!row) return null;
  return {
    id: row.id,
    projectId: row.project_id,
    status: row.status,
    errorMessage: row.error_message ?? null,
    componentCount: Number(row.component_count ?? 0),
    vulnerabilityCount: Number(row.vulnerability_count ?? 0),
    anomalyCount: Number(row.anomaly_count ?? 0),
    createdAt: toIso(row.created_at),
    startedAt: toIso(row.started_at),
    completedAt: toIso(row.completed_at),
  };
}

function buildDiagnosticMessage(scanResult, tempDir) {
  const parts = [];
  if (Array.isArray(scanResult?.errors)) {
    for (const err of scanResult.errors) {
      if (typeof err === 'string') {
        parts.push(err);
      } else if (err && err.message) {
        parts.push(err.code ? `[${err.code}] ${err.message}` : err.message);
      }
    }
  }
  if (parts.length === 0 && Array.isArray(scanResult?.warnings)) {
    for (const warn of scanResult.warnings) {
      if (typeof warn === 'string') {
        parts.push(warn);
      } else if (warn && warn.message) {
        parts.push(warn.code ? `[${warn.code}] ${warn.message}` : warn.message);
      }
    }
  }
  if (parts.length === 0) {
    parts.push('Project could not produce a valid CycloneDX 1.7 SBOM (package-lock.json v2 or v3 required).');
  }
  return redactFilesystemPaths(parts.slice(0, 5).join('; '), tempDir);
}

/**
 * Creates the SBOM scan execution service backed by PostgreSQL and the real `src/` engine.
 *
 * @param {object} deps
 * @param {import('pg').Pool} deps.pool
 * @param {object} deps.config
 * @param {Function} [deps.scanExecutor]
 * @param {Function} [deps.reportGenerator]
 * @param {object} [deps.scanOptions]
 */
export function createScanService({
  pool,
  config,
  scanExecutor = executeScan,
  reportGenerator = generateReport,
  scanOptions = {},
}) {
  if (!pool) throw new Error('PostgreSQL pool is required for scan service.');

  const projectRepo = createProjectRepository(pool);
  const scanRepo = createScanRepository(pool);
  const comparisonRepo = createComparisonRepository(pool);
  const activeJobs = new Set();

  /**
   * Verifies that the project exists, belongs to `userId`, and has no active scan running.
   */
  async function assertCanQueueScan(userId, rawProjectId) {
    const projectId = validateUuid(rawProjectId, 'projectId');
    const project = await projectRepo.findByIdAndUser(projectId, userId);
    if (!project) {
      throw new HttpError(404, 'Project not found.', 'PROJECT_NOT_FOUND');
    }

    const active = await scanRepo.hasActiveScanForProject(projectId, userId);
    if (active) {
      throw new HttpError(
        409,
        'A scan is already pending or running for this project. Wait for it to finish before starting another.',
        'SCAN_ALREADY_IN_PROGRESS'
      );
    }

    return project;
  }

  /**
   * Validates uploaded project files, stages them safely in an isolated temp directory,
   * persists a `pending` scan row, and launches the background engine scan job.
   */
  async function startProjectScan(userId, rawProjectId, uploadedFiles, rawPathsField) {
    const project = await assertCanQueueScan(userId, rawProjectId);

    const sanitizedEntries = validateUploadedFiles(uploadedFiles, rawPathsField, {
      maxUploadBytes: config.maxUploadBytes,
      maxUploadFiles: config.maxUploadFiles,
    });

    const tempDir = materializeTempProject(sanitizedEntries, config?.uploadTempDir);
    const scanId = crypto.randomUUID();
    const now = new Date().toISOString();

    let scanRow;
    try {
      scanRow = await scanRepo.createPendingScan({
        id: scanId,
        projectId: project.id,
        userId,
        createdAt: now,
      });
      await projectRepo.touchUpdatedAt(project.id, userId, now);
    } catch (err) {
      cleanupTempProject(tempDir);
      throw err;
    }

    const jobPromise = runBackgroundScan({
      scanId,
      projectId: project.id,
      projectName: project.name,
      userId,
      tempDir,
    });

    activeJobs.add(jobPromise);
    jobPromise.finally(() => activeJobs.delete(jobPromise));

    return mapScanRecord(scanRow);
  }

  async function runBackgroundScan({ scanId, projectId, projectName, userId, tempDir }) {
    let timeoutHandle = null;

    try {
      await scanRepo.markRunning(scanId, new Date().toISOString());

      const engineOptions = {
        vulnerabilities: true,
        anomalies: true,
        timeoutMs: config.osvTimeoutMs,
        maxRetries: config.osvMaxRetries,
        ...scanOptions,
      };

      const scanPromise = scanExecutor(tempDir, engineOptions);
      const timeoutPromise = new Promise((_, reject) => {
        timeoutHandle = setTimeout(() => {
          reject(new Error(`Scan execution timed out after ${config.scanTimeoutMs}ms.`));
        }, config.scanTimeoutMs);
        if (typeof timeoutHandle.unref === 'function') {
          timeoutHandle.unref();
        }
      });

      const scanResult = await Promise.race([scanPromise, timeoutPromise]);
      clearTimeout(timeoutHandle);
      timeoutHandle = null;

      const rawReport = reportGenerator(scanResult);
      const virtualPath = `/${projectName.replace(/[^a-zA-Z0-9._-]/g, '-') || 'project'}`;
      const redactedReport = redactFilesystemPaths(rawReport, tempDir, virtualPath);
      const redactedBom = scanResult?.bom
        ? redactFilesystemPaths(scanResult.bom, tempDir, virtualPath)
        : null;

      const components = Array.isArray(scanResult?.components)
        ? scanResult.components.filter((c) => !c.isRoot)
        : [];
      const componentCount = components.length;

      const isCompleteValidBom = Boolean(
        scanResult?.status === ScanStatus.COMPLETE &&
        redactedBom &&
        scanResult?.validation?.valid
      );

      const completedAt = new Date().toISOString();
      const resultId = crypto.randomUUID();

      if (!isCompleteValidBom) {
        const errorMessage = buildDiagnosticMessage(scanResult, tempDir);
        await scanRepo.saveCompletedScanResult({
          scanId,
          status: 'failed',
          errorMessage,
          componentCount,
          vulnerabilityCount: 0,
          anomalyCount: 0,
          completedAt,
          resultId,
          sbomJson: null,
          vulnerabilityJson: null,
          anomalyJson: null,
          reportJson: redactedReport,
        });
      } else {
        const vulnerabilityJson = redactedReport?.vulnerabilities || null;
        const anomalyJson = redactedReport?.anomalies || null;
        const vulnerabilityCount = Number(vulnerabilityJson?.findings?.length ?? 0);
        const anomalyCount = Number(anomalyJson?.total ?? anomalyJson?.findings?.length ?? 0);

        let diagnosticNotice = null;
        if (vulnerabilityJson && vulnerabilityJson.status && vulnerabilityJson.status !== 'completed') {
          diagnosticNotice =
            vulnerabilityJson.status === 'failed'
              ? 'SBOM generated, but OSV vulnerability lookup failed; findings could not be verified.'
              : 'SBOM generated, but OSV vulnerability lookup completed only partially due to query errors.';
        }

        await scanRepo.saveCompletedScanResult({
          scanId,
          status: 'completed',
          errorMessage: diagnosticNotice,
          componentCount,
          vulnerabilityCount,
          anomalyCount,
          completedAt,
          resultId,
          sbomJson: redactedBom,
          vulnerabilityJson,
          anomalyJson,
          reportJson: redactedReport,
        });
      }

      await projectRepo.touchUpdatedAt(projectId, userId, completedAt);
    } catch (err) {
      if (timeoutHandle) clearTimeout(timeoutHandle);
      const safeError = redactFilesystemPaths(err?.message || 'Scan failed unexpectedly.', tempDir);
      try {
        await scanRepo.markFailed(scanId, {
          errorMessage: safeError,
          completedAt: new Date().toISOString(),
        });
        await projectRepo.touchUpdatedAt(projectId, userId, new Date().toISOString());
      } catch (dbErr) {
        console.error('[backend:scan] Failed to persist failure status:', sanitizeLogMessage(dbErr));
      }
    } finally {
      cleanupTempProject(tempDir);
    }
  }

  async function getScan(userId, rawScanId) {
    const scanId = validateUuid(rawScanId, 'scanId');
    const row = await scanRepo.findByIdAndUser(scanId, userId);
    if (!row) {
      throw new HttpError(404, 'Scan not found.', 'SCAN_NOT_FOUND');
    }
    return mapScanRecord(row);
  }

  async function getScanStatus(userId, rawScanId) {
    const scanId = validateUuid(rawScanId, 'scanId');
    const row = await scanRepo.findStatusByIdAndUser(scanId, userId);
    if (!row) {
      throw new HttpError(404, 'Scan not found.', 'SCAN_NOT_FOUND');
    }
    return mapScanRecord(row);
  }

  async function getScanResults(userId, rawScanId) {
    const scanId = validateUuid(rawScanId, 'scanId');
    const row = await scanRepo.findResultsByScanIdAndUser(scanId, userId);
    if (!row) {
      throw new HttpError(404, 'Scan not found.', 'SCAN_NOT_FOUND');
    }

    if (row.status === 'pending' || row.status === 'running') {
      throw new HttpError(
        409,
        `Scan results are not available yet while scan is ${row.status}.`,
        'SCAN_NOT_COMPLETED'
      );
    }

    return {
      scan: mapScanRecord(row),
      results: {
        sbom: row.sbom_json ?? null,
        vulnerabilities: row.vulnerability_json ?? null,
        anomalies: row.anomaly_json ?? null,
        report: row.report_json ?? null,
      },
    };
  }

  async function listProjectScans(userId, rawProjectId, query) {
    const projectId = validateUuid(rawProjectId, 'projectId');
    const project = await projectRepo.findByIdAndUser(projectId, userId);
    if (!project) {
      throw new HttpError(404, 'Project not found.', 'PROJECT_NOT_FOUND');
    }

    const { limit, offset } = parsePagination(query);
    const result = await scanRepo.listByProjectAndUser(projectId, userId, { limit, offset });

    return {
      scans: result.scans.map(mapScanRecord),
      pagination: {
        total: result.total,
        limit: result.limit,
        offset: result.offset,
      },
    };
  }

  async function waitForActiveScans() {
    while (activeJobs.size > 0) {
      await Promise.allSettled([...activeJobs]);
    }
  }

  /**
   * Marks scans left in `pending` or `running` state from prior processes as `failed`.
   */
  async function recoverInterruptedScans() {
    const now = new Date().toISOString();
    const message = 'Scan interrupted by server restart or unexpected shutdown before completion.';
    const recovered = await scanRepo.recoverInterruptedScans(now, message);
    return recovered.map(mapScanRecord);
  }

  /**
   * Retrieves persisted JSON report artifacts directly from PostgreSQL for download.
   */
  async function getScanDownload(userId, rawScanId, rawArtifact) {
    const artifact = String(rawArtifact || '').trim().toLowerCase();
    const artifactMap = {
      sbom: { column: 'sbom_json', suffix: 'sbom.cdx.json' },
      vulnerabilities: { column: 'vulnerability_json', suffix: 'vulnerabilities.json' },
      anomalies: { column: 'anomaly_json', suffix: 'anomalies.json' },
      report: { column: 'report_json', suffix: 'report.json' },
    };

    const spec = artifactMap[artifact];
    if (!spec) {
      throw new HttpError(
        400,
        'Download type must be one of: sbom, vulnerabilities, anomalies, report.',
        'INVALID_DOWNLOAD_TYPE'
      );
    }

    const scanId = validateUuid(rawScanId, 'scanId');
    const row = await scanRepo.findResultsByScanIdAndUser(scanId, userId);
    if (!row) {
      throw new HttpError(404, 'Scan not found.', 'SCAN_NOT_FOUND');
    }

    if (row.status === 'pending' || row.status === 'running') {
      throw new HttpError(
        409,
        `Scan downloads are not available yet while scan is ${row.status}.`,
        'SCAN_NOT_COMPLETED'
      );
    }

    const payload = row[spec.column];
    if (payload === null || payload === undefined) {
      throw new HttpError(
        404,
        `Requested "${artifact}" artifact is not available for this scan.`,
        'ARTIFACT_NOT_AVAILABLE'
      );
    }

    const project = await projectRepo.findByIdAndUser(row.project_id, userId);
    const rawBase = row.sbom_json?.metadata?.component?.name || project?.name || 'sbom';
    const safePrefix = rawBase
      .replace(/[^a-zA-Z0-9._-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 64) || 'sbom';

    const filename = `${safePrefix}-${scanId.slice(0, 8)}-${spec.suffix}`;
    return {
      artifact,
      filename,
      content: JSON.stringify(payload, null, 2),
    };
  }

  /**
   * Compares two completed scans belonging to the same authenticated user & project
   * using the engine's `compareInventories()` and persists results in PostgreSQL.
   */
  async function compareScans(userId, rawSourceScanId, rawTargetScanId) {
    const sourceScanId = validateUuid(rawSourceScanId, 'scanId');
    const targetScanId = validateUuid(rawTargetScanId, 'targetScanId');

    if (sourceScanId === targetScanId) {
      throw new HttpError(
        400,
        'Cannot compare a scan against itself. Choose two distinct scans.',
        'SELF_COMPARISON_NOT_ALLOWED'
      );
    }

    const [sourceRow, targetRow] = await Promise.all([
      scanRepo.findResultsByScanIdAndUser(sourceScanId, userId),
      scanRepo.findResultsByScanIdAndUser(targetScanId, userId),
    ]);

    if (!sourceRow || !targetRow) {
      throw new HttpError(404, 'One or both scans were not found.', 'SCAN_NOT_FOUND');
    }

    if (sourceRow.project_id !== targetRow.project_id) {
      throw new HttpError(
        400,
        'Scans can only be compared within the same project.',
        'DIFFERENT_PROJECTS'
      );
    }

    if (sourceRow.status !== 'completed' || targetRow.status !== 'completed') {
      throw new HttpError(
        409,
        'Both scans must be completed before comparing SBOMs.',
        'SCAN_NOT_COMPARABLE'
      );
    }

    if (!sourceRow.sbom_json || !targetRow.sbom_json) {
      throw new HttpError(
        409,
        'Both scans must contain valid CycloneDX SBOM results to compare.',
        'SCAN_NOT_COMPARABLE'
      );
    }

    const comparisonResult = compareInventories(sourceRow.sbom_json, targetRow.sbom_json);
    if (!comparisonResult || comparisonResult.status !== 'completed') {
      const msg = comparisonResult?.errors?.[0]?.message || 'SBOM comparison could not be completed.';
      throw new HttpError(422, msg, 'COMPARISON_FAILED', { errors: comparisonResult?.errors || [] });
    }

    const now = new Date().toISOString();
    const persistedPayload = {
      status: comparisonResult.status,
      summary: comparisonResult.summary,
      added: comparisonResult.added,
      removed: comparisonResult.removed,
      changed: comparisonResult.changed,
      unchanged: comparisonResult.unchanged,
      warnings: comparisonResult.warnings || [],
    };

    const saved = await comparisonRepo.upsertComparison({
      id: crypto.randomUUID(),
      userId,
      projectId: sourceRow.project_id,
      sourceScanId,
      targetScanId,
      summary: comparisonResult.summary,
      comparisonJson: persistedPayload,
      createdAt: now,
    });

    return {
      id: saved.id,
      projectId: saved.project_id,
      sourceScanId: saved.source_scan_id,
      targetScanId: saved.target_scan_id,
      createdAt: toIso(saved.created_at),
      ...persistedPayload,
    };
  }

  async function listProjectComparisons(userId, rawProjectId, query) {
    const projectId = validateUuid(rawProjectId, 'projectId');
    const project = await projectRepo.findByIdAndUser(projectId, userId);
    if (!project) {
      throw new HttpError(404, 'Project not found.', 'PROJECT_NOT_FOUND');
    }

    const { limit, offset } = parsePagination(query);
    const rows = await comparisonRepo.listByProjectAndUser(projectId, userId, { limit, offset });

    return rows.map((row) => ({
      id: row.id,
      projectId: row.project_id,
      sourceScanId: row.source_scan_id,
      targetScanId: row.target_scan_id,
      summary: {
        added: Number(row.added_count ?? 0),
        removed: Number(row.removed_count ?? 0),
        changed: Number(row.changed_count ?? 0),
        unchanged: Number(row.unchanged_count ?? 0),
      },
      createdAt: toIso(row.created_at),
    }));
  }

  return {
    assertCanQueueScan,
    startProjectScan,
    getScan,
    getScanStatus,
    getScanResults,
    getScanDownload,
    listProjectScans,
    compareScans,
    listProjectComparisons,
    recoverInterruptedScans,
    waitForActiveScans,
  };
}
