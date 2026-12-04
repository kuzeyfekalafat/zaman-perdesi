const crypto = require("crypto");

const ADMIN_EMAIL = "zamanperdesifilm@gmail.com";

module.exports = async function handler(req, res) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    const authHeader = req.headers.authorization || "";
    const idToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
    const firebaseApiKey = process.env.FIREBASE_WEB_API_KEY;
    if (!idToken || !firebaseApiKey) {
      return res.status(401).json({ error: "Yönetici oturumu doğrulanamadı." });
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
      return res.status(401).json({ error: "Firebase oturumu geçersiz veya süresi dolmuş." });
    }

    const identity = await verifyResponse.json();
    const user = identity.users && identity.users[0];
    if (!user || String(user.email || "").toLowerCase() !== ADMIN_EMAIL) {
      return res.status(403).json({ error: "ImageKit yükleme yetkisi yalnızca yöneticiye açıktır." });
    }

    const privateKey = process.env.IMAGEKIT_PRIVATE_KEY;
    const publicKey = process.env.IMAGEKIT_PUBLIC_KEY;
    if (!privateKey || !publicKey) {
      return res.status(503).json({ error: "ImageKit sunucu anahtarları tanımlanmamış." });
    }

    const token = crypto.randomUUID();
    const expire = Math.floor(Date.now() / 1000) + 30 * 60;
    const signature = crypto.createHmac("sha1", privateKey)
      .update(token + expire)
      .digest("hex");

    res.setHeader("Cache-Control", "no-store");
    return res.status(200).json({ token, expire, signature, publicKey });
  } catch (error) {
    console.error("ImageKit auth error:", error);
    return res.status(500).json({ error: "Güvenli yükleme yetkilendirmesi oluşturulamadı." });
  }
};
