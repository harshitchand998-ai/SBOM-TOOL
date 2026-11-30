import multer from 'multer';

/**
 * Configures Multer multipart upload middleware using memory storage bounded strictly
 * by configured byte and file limits.
 *
 * @param {{ maxUploadBytes: number, maxUploadFiles: number }} config
 */
export function createUploadMiddleware(config) {
  const storage = multer.memoryStorage();

  const upload = multer({
    storage,
    preservePath: true,
    limits: {
      fileSize: config.maxUploadBytes,
      files: config.maxUploadFiles,
      fields: config.maxUploadFiles + 20,
      parts: config.maxUploadFiles * 2 + 20,
    },
  });

  return upload.array('files', config.maxUploadFiles);
}
