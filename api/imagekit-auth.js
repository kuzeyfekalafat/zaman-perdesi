const crypto = require("crypto");

const ADMIN_EMAIL = "zamanperdesifilm@gmail.com";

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

    if (!idToken) {
      return res.status(401).json({
        code: "MISSING_ID_TOKEN",
        error: "Yönetici oturum anahtarı isteğe eklenmemiş. Yönetici hesabından çıkış yapıp yeniden giriş yapın."
      });
    }
    if (!firebaseApiKey) {
      console.error("ImageKit auth configuration error: FIREBASE_WEB_API_KEY is missing");
      return res.status(503).json({
        code: "MISSING_FIREBASE_API_KEY",
        error: "Sunucu yapılandırmasında Firebase Web API anahtarı eksik. Vercel Preview değişkenlerini kontrol edin."
      });
    }

    const verifyResponse = await fetch(
      "https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=" + encodeURIComponent(firebaseApiKey),
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ idToken })
      }
    );

    if (!verifyResponse.ok) {
      const verifyError = await verifyResponse.json().catch(() => ({}));
      const providerMessage = verifyError?.error?.message || "UNKNOWN_FIREBASE_ERROR";
      console.error("Firebase ID token verification failed:", verifyResponse.status, providerMessage);

      let message = "Firebase yönetici oturumu doğrulanamadı.";
      if (providerMessage === "INVALID_ID_TOKEN" || providerMessage === "TOKEN_EXPIRED") {
        message = "Yönetici oturumu geçersiz veya süresi dolmuş. Yönetici hesabından çıkış yapıp yeniden giriş yapın.";
      } else if (providerMessage === "API_KEY_INVALID" || providerMessage === "INVALID_API_KEY") {
        message = "Vercel'deki FIREBASE_WEB_API_KEY geçersiz görünüyor. Firebase Web API anahtarını kontrol etmeliyiz.";
      } else if (providerMessage === "PROJECT_NOT_FOUND" || providerMessage === "API_KEY_SERVICE_BLOCKED") {
        message = "Firebase API anahtarı veya proje API erişimi hatalı yapılandırılmış.";
      }

      return res.status(401).json({
        code: "FIREBASE_TOKEN_VERIFY_FAILED",
        error: message,
        providerCode: providerMessage
      });
    }

    const identity = await verifyResponse.json();
    const user = identity.users && identity.users[0];
    if (!user || String(user.email || "").toLowerCase() !== ADMIN_EMAIL) {
      return res.status(403).json({
        code: "ADMIN_REQUIRED",
        error: "ImageKit afiş yükleme yetkisi yalnızca Zaman Perdesi Film yöneticisine açıktır."
      });
    }

    const privateKey = process.env.IMAGEKIT_PRIVATE_KEY;
    const publicKey = process.env.IMAGEKIT_PUBLIC_KEY;
    if (!privateKey || !publicKey) {
      console.error("ImageKit auth configuration error: ImageKit key missing", {
        hasPrivateKey: Boolean(privateKey),
        hasPublicKey: Boolean(publicKey)
      });
      return res.status(503).json({
        code: "MISSING_IMAGEKIT_KEYS",
        error: "ImageKit anahtarları Vercel Preview ortamında eksik. IMAGEKIT_PUBLIC_KEY ve IMAGEKIT_PRIVATE_KEY değişkenlerini kontrol edin."
      });
    }

    const token = crypto.randomUUID();
    const expire = Math.floor(Date.now() / 1000) + 30 * 60;
    const signature = crypto.createHmac("sha1", privateKey)
      .update(token + expire)
      .digest("hex");

    return res.status(200).json({ token, expire, signature, publicKey });
  } catch (error) {
    console.error("ImageKit auth unexpected error:", error);
    return res.status(500).json({
      code: "IMAGEKIT_AUTH_INTERNAL_ERROR",
      error: "Güvenli yükleme yetkilendirmesi sırasında sunucu hatası oluştu."
    });
  }
};
