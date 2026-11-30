import express from 'express';

/**
 * Mounts project scan upload & scan history routes under `/api/projects/:projectId/scans`
 * and scan inspection routes under `/api/scans`.
 */
export function createProjectScanRoutes({ scanController, uploadMiddleware, requireAuth }) {
  const router = express.Router({ mergeParams: true });

  router.use(requireAuth);

  router.post(
    '/',
    scanController.preflightScanUpload,
    uploadMiddleware,
    scanController.createScan
  );
  router.get('/', scanController.listProjectScans);

  return router;
}

export function createScanRoutes({ scanController, requireAuth }) {
  const router = express.Router();

  router.use(requireAuth);

  router.get('/:scanId', scanController.getScan);
  router.get('/:scanId/status', scanController.getScanStatus);
  router.get('/:scanId/results', scanController.getScanResults);
  router.get('/:scanId/download/:artifact', scanController.downloadScanArtifact);
  router.post('/:scanId/compare', scanController.compareScans);

  return router;
}
