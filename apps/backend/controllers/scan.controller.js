/**
 * Express controller handlers for project scan triggering, status polling, and result retrieval.
 *
 * @param {object} deps
 * @param {ReturnType<import('../services/scan.service.js').createScanService>} deps.scanService
 */
export function createScanController({ scanService }) {
  async function preflightScanUpload(req, _res, next) {
    await scanService.assertCanQueueScan(req.user.id, req.params.projectId);
    return next();
  }

  async function createScan(req, res) {
    const scan = await scanService.startProjectScan(
      req.user.id,
      req.params.projectId,
      req.files,
      req.body?.paths
    );

    return res.status(202).json({
      success: true,
      scan,
    });
  }

  async function listProjectScans(req, res) {
    const data = await scanService.listProjectScans(
      req.user.id,
      req.params.projectId,
      req.query
    );

    return res.status(200).json({
      success: true,
      scans: data.scans,
      pagination: data.pagination,
    });
  }

  async function getScan(req, res) {
    const scan = await scanService.getScan(req.user.id, req.params.scanId);
    return res.status(200).json({
      success: true,
      scan,
    });
  }

  async function getScanStatus(req, res) {
    const status = await scanService.getScanStatus(req.user.id, req.params.scanId);
    return res.status(200).json({
      success: true,
      scan: status,
    });
  }

  async function getScanResults(req, res) {
    const payload = await scanService.getScanResults(req.user.id, req.params.scanId);
    return res.status(200).json({
      success: true,
      scan: payload.scan,
      results: payload.results,
    });
  }

  async function downloadScanArtifact(req, res) {
    const file = await scanService.getScanDownload(
      req.user.id,
      req.params.scanId,
      req.params.artifact
    );
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${file.filename}"`);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    return res.status(200).send(file.content);
  }

  async function compareScans(req, res) {
    const targetScanId = req.body && typeof req.body === 'object' ? req.body.targetScanId : undefined;
    const comparison = await scanService.compareScans(
      req.user.id,
      req.params.scanId,
      targetScanId
    );
    return res.status(200).json({
      success: true,
      comparison,
    });
  }

  async function listProjectComparisons(req, res) {
    const comparisons = await scanService.listProjectComparisons(
      req.user.id,
      req.params.projectId,
      req.query
    );
    return res.status(200).json({
      success: true,
      comparisons,
    });
  }

  return {
    preflightScanUpload,
    createScan,
    listProjectScans,
    getScan,
    getScanStatus,
    getScanResults,
    downloadScanArtifact,
    compareScans,
    listProjectComparisons,
  };
}
