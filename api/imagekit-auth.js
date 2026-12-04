const crypto = require("crypto");

module.exports = function handler(req, res) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }

  const privateKey = process.env.IMAGEKIT_PRIVATE_KEY;
  const publicKey = process.env.IMAGEKIT_PUBLIC_KEY;
  if (!privateKey || !publicKey) {
    return res.status(503).json({ error: "ImageKit server credentials are not configured." });
  }

  const token = crypto.randomUUID();
  const expire = Math.floor(Date.now() / 1000) + 30 * 60;
  const signature = crypto.createHmac("sha1", privateKey)
    .update(token + expire)
    .digest("hex");

  res.setHeader("Cache-Control", "no-store");
  return res.status(200).json({ token, expire, signature, publicKey });
};
