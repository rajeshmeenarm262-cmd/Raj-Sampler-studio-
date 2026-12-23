
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Admin-Token"
};

const DAY = 86400000;
const OFFLINE_DAYS = 30;
const GRACE_DAYS = 3;

function reply(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...cors, "Content-Type": "application/json" }
  });
}

async function hash(value) {
  const data = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)]
    .map(b => b.toString(16).padStart(2, "0")).join("");
}

function makeKey() {
  const bytes = crypto.getRandomValues(new Uint8Array(20));
  return "RAJ-" + [...bytes]
    .map(b => b.toString(16).padStart(2, "0"))
    .join("").toUpperCase();
}

function expiryDate(plan) {
  if (plan === "LIFETIME") return null;
  const date = new Date();
  date.setUTCMonth(date.getUTCMonth() + (plan === "6_MONTHS" ? 6 : 12));
  return date.toISOString();
}

function toBase64(bytes) {
  let result = "";
  for (const b of new Uint8Array(bytes)) {
    result += String.fromCharCode(b);
  }
  return btoa(result);
}

async function signedLicense(env, license, deviceHash, now) {
  if (!env.LICENSE_PRIVATE_KEY) {
    throw new Error("LICENSE_PRIVATE_KEY secret missing");
  }

  const issuedAt = now.toISOString();

  const payload = {
    v: 1,
    licenseId: license.id,
    plan: license.plan,
    status: "ACTIVE",
    deviceHash,
    issuedAt,
    serverTime: issuedAt,
    expiresAt: license.expires_at || null,
    offlineUntil: new Date(now.getTime() + OFFLINE_DAYS * DAY).toISOString(),
    graceUntil: new Date(now.getTime() +
      (OFFLINE_DAYS + GRACE_DAYS) * DAY).toISOString()
  };

  const keyBytes = Uint8Array.from(
    atob(env.LICENSE_PRIVATE_KEY), c => c.charCodeAt(0)
  );

  const key = await crypto.subtle.importKey(
    "pkcs8",
    keyBytes,
    { name: "Ed25519" },
    false,
    ["sign"]
  );

  const message = new TextEncoder().encode(JSON.stringify(payload));
  const signature = await crypto.subtle.sign(
    { name: "Ed25519" }, key, message
  );

  return {
  payload,
  signedPayload: toBase64(message),
  signature: toBase64(signature)
};
}

export default {
  async fetch(request, env) {
    try {
      if (request.method === "OPTIONS") {
        return new Response(null, { headers: cors });
      }

      if (request.method !== "POST") {
        return reply({ error: "POST method required" }, 405);
      }

      const path = new URL(request.url).pathname;
      const body = await request.json();

      const token = request.headers.get("X-Admin-Token") ||
        (request.headers.get("Authorization") || "")
          .replace(/^Bearer\s+/i, "");

      const isAdmin = Boolean(env.ADMIN_TOKEN) &&
        token.trim() === env.ADMIN_TOKEN.trim();

      if (path === "/admin/licenses") {
        if (!isAdmin) return reply({ error: "Unauthorized" }, 401);

        const { customerName, customerPhone, plan, notes } = body;

        if (!["6_MONTHS", "YEARLY", "LIFETIME"].includes(plan)) {
          return reply({ error: "Invalid plan" }, 400);
        }

        const licenseKey = makeKey();
        const id = crypto.randomUUID();

        await env.DB.prepare(`
          INSERT INTO licenses
          (id, license_key_hash, customer_name, customer_phone, plan, status, notes)
          VALUES (?, ?, ?, ?, ?, 'INACTIVE', ?)
        `).bind(
          id, await hash(licenseKey),
          customerName || null,
          customerPhone || null,
          plan, notes || null
        ).run();

        return reply({
          success: true,
          licenseKey,
          plan,
          status: "INACTIVE"
        });
      }

      if (path === "/admin/revoke") {
        if (!isAdmin) return reply({ error: "Unauthorized" }, 401);

        const result = await env.DB.prepare(
          "UPDATE licenses SET status='REVOKED' WHERE license_key_hash=?"
        ).bind(await hash(body.licenseKey || "")).run();

        return reply({ success: result.meta.changes > 0 });
      }

      if (path === "/admin/reset-device") {
        if (!isAdmin) return reply({ error: "Unauthorized" }, 401);

        const license = await env.DB.prepare(
          "SELECT id FROM licenses WHERE license_key_hash=?"
        ).bind(await hash(body.licenseKey || "")).first();

        if (!license) return reply({ error: "License not found" }, 404);

        await env.DB.prepare(
          "DELETE FROM license_devices WHERE license_id=?"
        ).bind(license.id).run();

        await env.DB.prepare(
          "UPDATE licenses SET status='INACTIVE', starts_at=NULL, expires_at=NULL WHERE id=?"
        ).bind(license.id).run();

        return reply({ success: true, message: "Device reset" });
      }

      if (path === "/activate" || path === "/verify") {
        const { licenseKey, deviceId } = body;

        if (!licenseKey || !deviceId) {
          return reply({ error: "License key and device ID required" }, 400);
        }

        const keyHash = await hash(licenseKey);
        const deviceHash = await hash(deviceId);

        const license = await env.DB.prepare(
          "SELECT * FROM licenses WHERE license_key_hash=?"
        ).bind(keyHash).first();

        if (!license) {
          return reply({ valid: false, error: "Invalid license" }, 404);
        }

        if (license.status === "REVOKED") {
          return reply({ valid: false, error: "License revoked" }, 403);
        }

        if (path === "/activate" && license.status === "INACTIVE") {
          const used = await env.DB.prepare(
            "SELECT id FROM license_devices WHERE device_id_hash=? AND status='ACTIVE'"
          ).bind(deviceHash).first();

          if (used) {
            return reply({ error: "This phone already has a license" }, 403);
          }

          const now = new Date();
          const expires = expiryDate(license.plan);

          await env.DB.prepare(`
            INSERT INTO license_devices
            (id, license_id, device_id_hash, status)
            VALUES (?, ?, ?, 'ACTIVE')
          `).bind(
            crypto.randomUUID(), license.id, deviceHash
          ).run();

          await env.DB.prepare(
            "UPDATE licenses SET status='ACTIVE', starts_at=?, expires_at=? WHERE id=?"
          ).bind(now.toISOString(), expires, license.id).run();

          license.status = "ACTIVE";
          license.expires_at = expires;
        }

        if (license.status !== "ACTIVE") {
          return reply({ valid: false, error: "License inactive" }, 403);
        }

        if (license.expires_at &&
            Date.now() >= Date.parse(license.expires_at)) {
          return reply({ valid: false, error: "License expired" }, 403);
        }

        const device = await env.DB.prepare(`
          SELECT * FROM license_devices
          WHERE license_id=? AND device_id_hash=? AND status='ACTIVE'
        `).bind(license.id, deviceHash).first();

        if (!device) {
          return reply({
            valid: false,
            error: "Device not authorized"
          }, 403);
        }

        const now = new Date();

        await env.DB.prepare(
          "UPDATE license_devices SET last_verified_at=? WHERE id=?"
        ).bind(now.toISOString(), device.id).run();

        await env.DB.prepare(`
          INSERT INTO license_verifications
          (id, license_id, verified_at, result, device_id_hash)
          VALUES (?, ?, ?, 'SUCCESS', ?)
        `).bind(
          crypto.randomUUID(), license.id,
          now.toISOString(), deviceHash
        ).run();

        const signed = await signedLicense(
          env, license, deviceHash, now
        );

        return reply({ valid: true, ...signed });
      }

      return reply({ error: "Route not found" }, 404);

    } catch (error) {
      return reply({
        error: "Server error",
        message: error.message
      }, 500);
    }
  }
};
