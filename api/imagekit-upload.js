const ADMIN_EMAIL = "zamanperdesifilm@gmail.com";
const MAX_FILE_BYTES = 4 * 1024 * 1024;

module.exports.config = {
  api: { bodyParser: false }
};

async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_FILE_BYTES) {
      const error = new Error("Afiş 4 MB sınırını aşıyor.");
      error.statusCode = 413;
      throw error;
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ code: "METHOD_NOT_ALLOWED", error: "Method not allowed" });
  }

  try {
    const authHeader = req.headers.authorization || "";
    const idToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
    const firebaseApiKey = process.env.FIREBASE_WEB_API_KEY;
    const privateKey = process.env.IMAGEKIT_PRIVATE_KEY;

    if (!idToken) return res.status(401).json({ code: "MISSING_ID_TOKEN", error: "Yönetici oturumu bulunamadı. Yeniden giriş yapın." });
    if (!firebaseApiKey) return res.status(503).json({ code: "MISSING_FIREBASE_API_KEY", error: "Firebase sunucu anahtarı eksik." });
    if (!privateKey) return res.status(503).json({ code: "MISSING_IMAGEKIT_PRIVATE_KEY", error: "ImageKit özel anahtarı sunucuda bulunamadı." });

    const verifyResponse = await fetch("https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=" + encodeURIComponent(firebaseApiKey), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ idToken })
    });
    const identity = await verifyResponse.json().catch(() => ({}));
    if (!verifyResponse.ok) return res.status(401).json({ code: "FIREBASE_TOKEN_VERIFY_FAILED", error: "Yönetici oturumu doğrulanamadı." });

    const user = identity.users && identity.users[0];
    if (!user || String(user.email || "").toLowerCase() !== ADMIN_EMAIL) {
      return res.status(403).json({ code: "ADMIN_REQUIRED", error: "Bu yükleme yalnızca Zaman Perdesi Film yöneticisine açıktır." });
    }

    const contentType = String(req.headers["content-type"] || "");
    if (!/^image\/(jpeg|png|webp|avif)$/i.test(contentType)) {
      return res.status(400).json({ code: "INVALID_IMAGE_TYPE", error: "Afiş JPG, PNG, WEBP veya AVIF olmalı." });
    }

    const fileName = String(req.headers["x-file-name"] || "poster").replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 180);
    const folderRaw = String(req.headers["x-file-folder"] || "/films");
    const folder = folderRaw.startsWith("/films/") ? folderRaw.replace(/[^a-zA-Z0-9/_-]/g, "").slice(0, 180) : "/films";
    const fileBuffer = await readBody(req);
    if (!fileBuffer.length) return res.status(400).json({ code: "EMPTY_FILE", error: "Gönderilen afiş dosyası boş." });

    const form = new FormData();
    form.append("file", new Blob([fileBuffer], { type: contentType }), fileName);
    form.append("fileName", fileName);
    form.append("folder", folder);
    form.append("useUniqueFileName", "true");

    const basicAuth = Buffer.from(privateKey + ":").toString("base64");
    const uploadResponse = await fetch("https://upload.imagekit.io/api/v1/files/upload", {
      method: "POST",
      headers: { Authorization: "Basic " + basicAuth },
      body: form
    });
    const result = await uploadResponse.json().catch(() => ({}));
    if (!uploadResponse.ok) {
      console.error("ImageKit server upload failed:", uploadResponse.status, result.message || "Unknown ImageKit error");
      return res.status(uploadResponse.status >= 500 ? 502 : uploadResponse.status).json({
        code: "IMAGEKIT_UPLOAD_FAILED",
        error: result.message || "ImageKit görseli kabul etmedi.",
        providerStatus: uploadResponse.status
      });
    }

    return res.status(200).json({ url: result.url, fileId: result.fileId, name: result.name });
  } catch (error) {
    const status = error.statusCode || 500;
    console.error("ImageKit proxy upload error:", error);
    return res.status(status).json({
      code: status === 413 ? "FILE_TOO_LARGE" : "IMAGEKIT_PROXY_ERROR",
      error: error.message || "Sunucu tarafında görsel yükleme hatası oluştu."
    });
  }
};
