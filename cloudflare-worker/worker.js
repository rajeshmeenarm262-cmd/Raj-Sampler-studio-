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

async function sha256(value) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)]
    .map(b => b.toString(16).padStart(2, "0")).join("");
}

function makeKey() {
  const bytes = crypto.getRandomValues(new Uint8Array(20));
  return "RAJ-" + [...bytes]
    .map(b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

function expiryDate(plan) {
  if (plan === "LIFETIME") return null;
  const date = new Date();
  date.setUTCMonth(date.getUTCMonth() + (plan === "6_MONTHS" ? 6 : 12));
  return date.toISOString();
}

function toBase64(bytes) {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

async function signedLicense(env, license, deviceHash, now) {
  if (!env.LICENSE_PRIVATE_KEY) {
    throw new Error("LICENSE_PRIVATE_KEY secret is missing");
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
    graceUntil: new Date(now.getTime() + (OFFLINE_DAYS + GRACE_DAYS) * DAY).toISOString()
  };

  const keyBytes = Uint8Array.from(
    atob(env.LICENSE_PRIVATE_KEY), c => c.charCodeAt(0)
  );

  const key = await crypto.subtle.importKey(
    "pkcs8", keyBytes, { name: "Ed25519" }, false, ["sign"]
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

      const url = new URL(request.url);
      const path = url.pathname;
      const body = await request.json();

      const suppliedToken =
        request.headers.get("X-Admin-Token") ||
        (request.headers.get("Authorization") || "")
          .replace(/^Bearer\s+/i, "");

      const isAdmin =
        Boolean(env.ADMIN_TOKEN) &&
        suppliedToken.trim() === env.ADMIN_TOKEN.trim();

      // ADMIN: LIST LICENSES
      if (path === "/admin/list") {
        if (!isAdmin) return reply({ error: "Unauthorized" }, 401);

        const rows = await env.DB.prepare(`
          SELECT
            l.id, l.customer_name, l.customer_phone,
            l.plan, l.status, l.starts_at, l.expires_at, l.notes,
            (SELECT COUNT(*) FROM license_devices d
             WHERE d.license_id=l.id AND d.status='ACTIVE') AS active_devices,
            (SELECT MAX(v.verified_at) FROM license_verifications v
             WHERE v.license_id=l.id) AS last_verified_at
          FROM licenses l
          ORDER BY l.rowid DESC LIMIT 500
        `).all();

        return reply({ success: true, licenses: rows.results || [] });
      }

      // ADMIN: CREATE LICENSE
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
          (id, license_key_hash, customer_name, customer_phone,
           plan, status, notes)
          VALUES (?, ?, ?, ?, ?, 'INACTIVE', ?)
        `).bind(
          id, await sha256(licenseKey),
          customerName || null, customerPhone || null,
          plan, notes || null
        ).run();

        return reply({
          success: true,
          licenseKey,
          plan,
          status: "INACTIVE"
        });
      }

      // ADMIN: REVOKE LICENSE
      if (path === "/admin/revoke") {
        if (!isAdmin) return reply({ error: "Unauthorized" }, 401);

        const result = body.licenseId
          ? await env.DB.prepare(
              "UPDATE licenses SET status='REVOKED' WHERE id=?"
            ).bind(body.licenseId).run()
          : await env.DB.prepare(
              "UPDATE licenses SET status='REVOKED' WHERE license_key_hash=?"
            ).bind(await sha256(body.licenseKey || "")).run();

        return reply({ success: result.meta.changes > 0 });
      }

      // ADMIN: RESET DEVICE
      if (path === "/admin/reset-device") {
        if (!isAdmin) return reply({ error: "Unauthorized" }, 401);

        const license = body.licenseId
          ? await env.DB.prepare(
              "SELECT id FROM licenses WHERE id=?"
            ).bind(body.licenseId).first()
          : await env.DB.prepare(
              "SELECT id FROM licenses WHERE license_key_hash=?"
            ).bind(await sha256(body.licenseKey || "")).first();

        if (!license) {
          return reply({ error: "License not found" }, 404);
        }

        await env.DB.prepare(
          "DELETE FROM license_devices WHERE license_id=?"
        ).bind(license.id).run();

        await env.DB.prepare(
          "UPDATE licenses SET status='INACTIVE', starts_at=NULL, expires_at=NULL WHERE id=?"
        ).bind(license.id).run();

        return reply({ success: true, message: "Device reset" });
      }

      // CUSTOMER: ACTIVATE / VERIFY
      if (path === "/activate" || path === "/verify") {
        const { licenseKey, deviceId } = body;

        if (!licenseKey || !deviceId) {
          return reply({ error: "License key and device ID required" }, 400);
        }

        const keyHash = await sha256(licenseKey);
        const deviceHash = await sha256(deviceId);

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
          const alreadyUsed = await env.DB.prepare(`
            SELECT id FROM license_devices
            WHERE device_id_hash=? AND status='ACTIVE'
          `).bind(deviceHash).first();

          if (alreadyUsed) {
            return reply({ error: "This phone already has a license" }, 403);
          }

          const now = new Date();
          const expiresAt = expiryDate(license.plan);

          await env.DB.prepare(`
            INSERT INTO license_devices
            (id, license_id, device_id_hash, status)
            VALUES (?, ?, ?, 'ACTIVE')
          `).bind(
            crypto.randomUUID(), license.id, deviceHash
          ).run();

          await env.DB.prepare(`
            UPDATE licenses
            SET status='ACTIVE', starts_at=?, expires_at=?
            WHERE id=?
          `).bind(now.toISOString(), expiresAt, license.id).run();

          license.status = "ACTIVE";
          license.expires_at = expiresAt;
        }

        if (license.status !== "ACTIVE") {
          return reply({ valid: false, error: "License inactive" }, 403);
        }

        if (license.expires_at && Date.now() >= Date.parse(license.expires_at)) {
          return reply({ valid: false, error: "License expired" }, 403);
        }

        const device = await env.DB.prepare(`
          SELECT * FROM license_devices
          WHERE license_id=? AND device_id_hash=? AND status='ACTIVE'
        `).bind(license.id, deviceHash).first();

        if (!device) {
          return reply({
            valid: false,
            error: "Device not authorized or license belongs to another phone"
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

        const signed = await signedLicense(env, license, deviceHash, now);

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
