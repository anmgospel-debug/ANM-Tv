const {
  S3Client,
  CreateMultipartUploadCommand,
  UploadPartCommand,
  CompleteMultipartUploadCommand,
  AbortMultipartUploadCommand,
  DeleteObjectCommand
} = require("@aws-sdk/client-s3");
const { getSignedUrl } = require("@aws-sdk/s3-request-presigner");

const s3 = new S3Client({
  region: process.env.S3_REGION || "auto",
  endpoint: process.env.S3_ENDPOINT,
  credentials: {
    accessKeyId: process.env.S3_ACCESS_KEY_ID,
    secretAccessKey: process.env.S3_SECRET_ACCESS_KEY
  }
});

const BUCKET = process.env.S3_BUCKET;
const PUBLIC_BASE = (process.env.S3_PUBLIC_BASE_URL || "").replace(/\/$/, "");

// 1. Start Multipart Upload (Supports up to 10GB+ files)
async function initMultipartUpload(fileName, contentType, folder = "videos") {
  const safeName = fileName.replace(/[^a-zA-Z0-9._-]/g, "_");
  const key = `${folder}/${Date.now()}_${safeName}`;

  const cmd = new CreateMultipartUploadCommand({
    Bucket: BUCKET,
    Key: key,
    ContentType: contentType || "video/mp4"
  });

  const res = await s3.send(cmd);
  return {
    uploadId: res.UploadId,
    key,
    publicUrl: `${PUBLIC_BASE}/${key}`
  };
}

// 2. Get Signed URL for Each Chunk (Part 1, 2, 3...)
async function getPartSignedUrl(key, uploadId, partNumber) {
  const cmd = new UploadPartCommand({
    Bucket: BUCKET,
    Key: key,
    UploadId: uploadId,
    PartNumber: Number(partNumber)
  });
  return await getSignedUrl(s3, cmd, { expiresIn: 3600 });
}

// 3. Complete Multipart Upload & Assemble 10GB File
async function completeMultipartUpload(key, uploadId, parts) {
  const sortedParts = parts
    .map(p => ({ PartNumber: Number(p.PartNumber), ETag: p.ETag }))
    .sort((a, b) => a.PartNumber - b.PartNumber);

  const cmd = new CompleteMultipartUploadCommand({
    Bucket: BUCKET,
    Key: key,
    UploadId: uploadId,
    MultipartUpload: { Parts: sortedParts }
  });

  await s3.send(cmd);
  return `${PUBLIC_BASE}/${key}`;
}

// 4. Abort Upload if Cancelled
async function abortMultipartUpload(key, uploadId) {
  const cmd = new AbortMultipartUploadCommand({
    Bucket: BUCKET,
    Key: key,
    UploadId: uploadId
  });
  await s3.send(cmd);
}

// 5. Delete Media File from Storage
async function deleteStorageObject(key) {
  if (!key) return;
  await s3.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: key }));
}

module.exports = {
  initMultipartUpload,
  getPartSignedUrl,
  completeMultipartUpload,
  abortMultipartUpload,
  deleteStorageObject
};
