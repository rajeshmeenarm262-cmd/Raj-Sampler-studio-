
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Admin-Token"
};
const DAY = 24 * 60 * 60 * 1000;
const OFFLINE_DAYS = 30;
const GRACE_DAYS = 3;

function reply(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { ...cors, "Content-Type": "application/json" } });
}
async function sha256(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, "0")).join("");
}
function makeKey() {
  const bytes = crypto.getRandomValues(new Uint8Array(20));
  return "RAJ-" + [...bytes].map(b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}
function expiryDate(plan) {
  if (plan === "LIFETIME") return null;
  const date = new Date();
  date.setUTCMonth(date.getUTCMonth() + (plan === "6_MONTHS" ? 6 : 12));
  return date.toISOString();
}
function toBase64(bytes) {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary);
}
async function signedLicense(env, license, deviceHash, now) {
  if (!env.LICENSE_PRIVATE_KEY) throw new Error("LICENSE_PRIVATE_KEY secret is missing");
  const issuedAt = now.toISOString();
  const payload = {
    v: 1, licenseId: license.id, plan: license.plan, status: "ACTIVE", deviceHash,
    issuedAt, serverTime: issuedAt, expiresAt: license.expires_at || null,
    offlineUntil: new Date(now.getTime() + OFFLINE_DAYS * DAY).toISOString(),
    graceUntil: new Date(now.getTime() + (OFFLINE_DAYS + GRACE_DAYS) * DAY).toISOString()
  };
  const keyBytes = Uint8Array.from(atob(env.LICENSE_PRIVATE_KEY), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", keyBytes, { name: "Ed25519" }, false, ["sign"]);
  const message = new TextEncoder().encode(JSON.stringify(payload));
  const signature = await crypto.subtle.sign({ name: "Ed25519" }, key, message);
  return { payload, signedPayload: toBase64(message), signature: toBase64(signature) };
}
function adminOnly(isAdmin) {
  return !isAdmin ? reply({ error: "Unauthorized" }, 401) : null;
}

export default {
  async fetch(request, env) {
    try {
      if (request.method === "OPTIONS") return new Response(null, { headers: cors });
      const path = new URL(request.url).pathname;
      if (path === "/purchase-settings" && request.method === "GET") {
        const row = await env.DB.prepare("SELECT settings_json FROM purchase_settings WHERE id=1").first();
        const defaults = {
          sixMonthRegular:499, sixMonthOffer:399, yearlyRegular:899, yearlyOffer:699,
          lifetimeRegular:1499, lifetimeOffer:1199, offerEnabled:true,
          whatsappNumber:"", helpLine:"", supportEmail:"", phonePeQrImage:"", brandLogoImage:""
        };
        let settings = defaults;
        if (row?.settings_json) { try { settings = { ...defaults, ...JSON.parse(row.settings_json) }; } catch {} }
        return reply({ success:true, settings });
      }

      if (path === "/payment-request" && request.method === "POST") {
        const input = await request.json();
        if (String(input.website || "").trim()) return reply({error:"Request could not be accepted"},400);

        const customerName = String(input.customerName || "").trim().slice(0,120);
        const customerMobile = String(input.customerMobile || "").replace(/\D/g,"");
        const planLabel = String(input.plan || "");
        const plans = {
          "6 Months": { key:"sixMonth", code:"6_MONTHS", label:"6 महीने" },
          "1 Year": { key:"yearly", code:"YEARLY", label:"1 साल" },
          "Lifetime": { key:"lifetime", code:"LIFETIME", label:"Lifetime" }
        };
        const selected = plans[planLabel];
        if (!customerName || !/^[6-9][0-9]{9}$/.test(customerMobile) || !selected) return reply({error:"Valid name, mobile and plan are required"},400);

        // TEST-only abuse controls: short duplicate cooldown per mobile+plan and a generous IP window.
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS payment_request_limits (limit_key TEXT PRIMARY KEY, window_started_at INTEGER NOT NULL, request_count INTEGER NOT NULL)").run();
        const nowMs = Date.now();
        const duplicate = await env.DB.prepare("SELECT created_at FROM payment_requests WHERE customer_mobile=? AND plan=? AND created_at>=? ORDER BY created_at DESC LIMIT 1").bind(customerMobile, selected.code, new Date(nowMs - 2 * 60 * 1000).toISOString()).first();
        if (duplicate) return reply({error:"A request for this mobile number and plan was just submitted. Please wait 2 minutes before trying again."},429);
        const clientIp = request.headers.get("CF-Connecting-IP") || "";
        if (clientIp) {
          const ipKey = "ip:" + await sha256(clientIp);
          const windowMs = 10 * 60 * 1000;
          const limitRow = await env.DB.prepare("INSERT INTO payment_request_limits (limit_key,window_started_at,request_count) VALUES (?,?,1) ON CONFLICT(limit_key) DO UPDATE SET request_count=CASE WHEN window_started_at<=? THEN 1 ELSE request_count+1 END, window_started_at=CASE WHEN window_started_at<=? THEN excluded.window_started_at ELSE window_started_at END RETURNING request_count").bind(ipKey, nowMs, nowMs - windowMs, nowMs - windowMs).first();
          if (Number(limitRow?.request_count || 0) > 20) return reply({error:"Too many requests from this network. Please wait a few minutes and try again."},429);
        }

        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS purchase_settings (
          id INTEGER PRIMARY KEY CHECK (id=1),
          settings_json TEXT NOT NULL,
          updated_at TEXT NOT NULL
        )`).run();
        const row = await env.DB.prepare("SELECT settings_json FROM purchase_settings WHERE id=1").first();
        const defaults = {sixMonthRegular:499,sixMonthOffer:399,yearlyRegular:899,yearlyOffer:699,lifetimeRegular:1499,lifetimeOffer:1199,offerEnabled:true};
        let settings=defaults;
        if(row?.settings_json){try{settings={...defaults,...JSON.parse(row.settings_json)}}catch{}}
        const amount = settings.offerEnabled ? settings[selected.key+"Offer"] : settings[selected.key+"Regular"];
        if(!Number.isSafeInteger(amount)||amount<0)return reply({error:"Plan price is not configured correctly"},500);
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS payment_requests (
          id TEXT PRIMARY KEY, customer_name TEXT NOT NULL, customer_mobile TEXT NOT NULL,
          plan TEXT NOT NULL, plan_label TEXT NOT NULL, amount INTEGER NOT NULL,
          status TEXT NOT NULL DEFAULT 'PENDING', created_at TEXT NOT NULL,
          reviewed_at TEXT, license_id TEXT UNIQUE
        )`).run();
        const requestId=crypto.randomUUID();
        await env.DB.prepare("INSERT INTO payment_requests (id,customer_name,customer_mobile,plan,plan_label,amount,status,created_at) VALUES (?,?,?,?,?,?,'PENDING',?)")
          .bind(requestId,customerName,customerMobile,selected.code,selected.label,amount,new Date().toISOString()).run();
        return reply({success:true,requestId,amount});
      }

      if (request.method !== "POST" && !(request.method === "GET" && (path === "/admin/purchase-settings" || path === "/admin/payments")) ) return reply({ error: "Method not allowed" }, 405);
      const body = request.method === "POST" ? await request.json() : {};
      const suppliedToken = request.headers.get("X-Admin-Token") ||
        (request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
      const isAdmin = Boolean(env.ADMIN_TOKEN) && suppliedToken === env.ADMIN_TOKEN;

      if (path.startsWith("/admin/")) {
        const denied = adminOnly(isAdmin);
        if (denied) return denied;
      }


      if (path === "/purchase-settings") {
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS purchase_settings (
          id INTEGER PRIMARY KEY CHECK (id=1),
          settings_json TEXT NOT NULL,
          updated_at TEXT NOT NULL
        )`).run();
        const row = await env.DB.prepare("SELECT settings_json FROM purchase_settings WHERE id=1").first();
        const defaults = {
          sixMonthRegular:499, sixMonthOffer:399, yearlyRegular:899, yearlyOffer:699,
          lifetimeRegular:1499, lifetimeOffer:1199, offerEnabled:true,
          whatsappNumber:"", helpLine:"", supportEmail:"", phonePeQrImage:"", brandLogoImage:""
        };
        let settings = defaults;
        if (row?.settings_json) {
          try { settings = { ...defaults, ...JSON.parse(row.settings_json) }; } catch {}
        }
        return reply({ success:true, settings });
      }

      if (path === "/admin/purchase-settings") {
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS purchase_settings (
          id INTEGER PRIMARY KEY CHECK (id=1),
          settings_json TEXT NOT NULL,
          updated_at TEXT NOT NULL
        )`).run();
        const defaults = {
          sixMonthRegular:499, sixMonthOffer:399, yearlyRegular:899, yearlyOffer:699,
          lifetimeRegular:1499, lifetimeOffer:1199, offerEnabled:true,
          whatsappNumber:"", helpLine:"", supportEmail:"", phonePeQrImage:"", brandLogoImage:""
        };
        if (request.method === "GET") {
          const row = await env.DB.prepare("SELECT settings_json FROM purchase_settings WHERE id=1").first();
          let settings = defaults;
          if (row?.settings_json) { try { settings = { ...defaults, ...JSON.parse(row.settings_json) }; } catch {} }
          return reply({ success:true, settings });
        }
        const input = body.settings && typeof body.settings === "object" ? body.settings : body;
        const keys = ["sixMonthRegular","sixMonthOffer","yearlyRegular","yearlyOffer","lifetimeRegular","lifetimeOffer"];
        for (const key of keys) {
          if (!Number.isSafeInteger(input[key]) || input[key] < 0) return reply({ error:"Invalid price: "+key },400);
        }
        const settings = {
          sixMonthRegular:input.sixMonthRegular, sixMonthOffer:input.sixMonthOffer,
          yearlyRegular:input.yearlyRegular, yearlyOffer:input.yearlyOffer,
          lifetimeRegular:input.lifetimeRegular, lifetimeOffer:input.lifetimeOffer,
          offerEnabled:input.offerEnabled === true,
          whatsappNumber:String(input.whatsappNumber||"").replace(/[^0-9]/g,"").slice(0,15),
          helpLine:String(input.helpLine||"").trim().slice(0,80),
          supportEmail:String(input.supportEmail||"").trim().slice(0,120),
          phonePeQrImage:String(input.phonePeQrImage||"").trim(),
          brandLogoImage:String(input.brandLogoImage||"").trim()
        };
        if (settings.phonePeQrImage && !/^https:\/\//i.test(settings.phonePeQrImage) && !/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(settings.phonePeQrImage)) return reply({ error:"QR image must be HTTPS URL or supported image data" },400);
        if (settings.phonePeQrImage.length > 410000) return reply({ error:"QR image is too large (max 300 KB file)" },413);
        if (settings.brandLogoImage && !/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(settings.brandLogoImage)) return reply({ error:"Logo must be a supported uploaded image" },400);
        if (settings.brandLogoImage.length > 410000) return reply({ error:"Logo is too large (max 300 KB file)" },413);
        if (JSON.stringify(settings).length > 850000) return reply({ error:"Combined QR and logo images are too large" },413);
        if (settings.supportEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(settings.supportEmail)) return reply({ error:"Invalid support email" },400);
        await env.DB.prepare("INSERT INTO purchase_settings (id,settings_json,updated_at) VALUES (1,?,?) ON CONFLICT(id) DO UPDATE SET settings_json=excluded.settings_json,updated_at=excluded.updated_at")
          .bind(JSON.stringify(settings),new Date().toISOString()).run();
        return reply({ success:true, settings });
      }


      if (path === "/admin/payments") {
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS payment_requests (
          id TEXT PRIMARY KEY, customer_name TEXT NOT NULL, customer_mobile TEXT NOT NULL,
          plan TEXT NOT NULL, plan_label TEXT NOT NULL, amount INTEGER NOT NULL,
          status TEXT NOT NULL DEFAULT 'PENDING', created_at TEXT NOT NULL,
          reviewed_at TEXT, license_id TEXT UNIQUE
        )`).run();
        const result=await env.DB.prepare("SELECT * FROM payment_requests ORDER BY created_at DESC LIMIT 500").all();
        return reply({success:true,payments:result.results||[]});
      }
      if (path === "/admin/payment-action") {
        const paymentId=String(body.paymentId||"");
        const action=String(body.action||"");
        if(!paymentId||!["APPROVED","REJECTED"].includes(action))return reply({error:"Payment ID and valid action are required"},400);
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS payment_requests (
          id TEXT PRIMARY KEY, customer_name TEXT NOT NULL, customer_mobile TEXT NOT NULL,
          plan TEXT NOT NULL, plan_label TEXT NOT NULL, amount INTEGER NOT NULL,
          status TEXT NOT NULL DEFAULT 'PENDING', created_at TEXT NOT NULL,
          reviewed_at TEXT, license_id TEXT UNIQUE
        )`).run();
        const payment=await env.DB.prepare("SELECT * FROM payment_requests WHERE id=?").bind(paymentId).first();
        if(!payment)return reply({error:"Payment request not found"},404);
        if(payment.status!=="PENDING")return reply({error:"Payment request has already been reviewed"},409);
        if(action==="REJECTED"){
          const result=await env.DB.prepare("UPDATE payment_requests SET status='REJECTED',reviewed_at=? WHERE id=? AND status='PENDING'")
            .bind(new Date().toISOString(),paymentId).run();
          if(!result.meta?.changes)return reply({error:"Payment request was already reviewed"},409);
          return reply({success:true,status:"REJECTED"});
        }
        const licenseKey=makeKey(), licenseId=crypto.randomUUID(), now=new Date().toISOString();
        const hash=await sha256(licenseKey);
        const batch=await env.DB.batch([
          env.DB.prepare("UPDATE payment_requests SET status='APPROVED',reviewed_at=?,license_id=? WHERE id=? AND status='PENDING'").bind(now,licenseId,paymentId),
          env.DB.prepare(`INSERT INTO licenses (id,license_key_hash,customer_name,customer_phone,plan,status,notes)
            SELECT ?,?,?,?,?,'INACTIVE',? FROM payment_requests WHERE id=? AND status='APPROVED' AND license_id=?`)
            .bind(licenseId,hash,payment.customer_name,payment.customer_mobile,payment.plan,"Payment request "+paymentId,paymentId,licenseId)
        ]);
        if(!batch?.[0]?.meta?.changes||!batch?.[1]?.meta?.changes)return reply({error:"Approval could not be completed; refresh and inspect the request before retrying"},409);
        return reply({success:true,status:"APPROVED",licenseId,licenseKey});
      }

      if (path === "/admin/list") {
        const result = await env.DB.prepare(`SELECT l.id, l.customer_name, l.customer_phone, l.plan, l.status,
          l.created_at, l.starts_at, l.expires_at, l.notes,
          (SELECT COUNT(*) FROM license_devices d WHERE d.license_id=l.id AND d.status='ACTIVE') AS active_devices
          FROM licenses l ORDER BY l.created_at DESC`).all();
        return reply({ success: true, licenses: result.results || [] });
      }

      if (path === "/admin/licenses") {
        const { customerName, customerPhone, plan, notes } = body;
        if (!customerName?.trim()) return reply({ error: "Customer name is required" }, 400);
        if (!["6_MONTHS", "YEARLY", "LIFETIME"].includes(plan)) return reply({ error: "Invalid plan" }, 400);
        const licenseKey = makeKey();
        const id = crypto.randomUUID();
        await env.DB.prepare(`INSERT INTO licenses (id, license_key_hash, customer_name, customer_phone, plan, status, notes)
          VALUES (?, ?, ?, ?, ?, 'INACTIVE', ?)`).bind(id, await sha256(licenseKey), customerName.trim(), customerPhone?.trim() || null, plan, notes?.trim() || null).run();
        return reply({ success: true, id, licenseKey, plan, status: "INACTIVE" });
      }
      if (path === "/admin/renew") {
        const { licenseId, plan } = body;

        if (!licenseId) {
          return reply({ error: "License ID required" }, 400);
        }

        if (!["6_MONTHS", "YEARLY", "LIFETIME"].includes(plan)) {
          return reply({ error: "Invalid renewal plan" }, 400);
        }

        const license = await env.DB.prepare(
          "SELECT id, plan, status, expires_at FROM licenses WHERE id=?"
        ).bind(licenseId).first();

        if (!license) {
          return reply({ error: "License not found" }, 404);
        }

        if (license.status !== "ACTIVE") {
          return reply({
            error: "Only active licenses can be renewed"
          }, 409);
        }

        if (license.plan === "LIFETIME" || !license.expires_at) {
          return reply({
            error: "Lifetime licenses do not require renewal"
          }, 409);
        }

        const now = new Date();
        const oldExpiry = license.expires_at || null;

        const base = oldExpiry && Date.parse(oldExpiry) > now.getTime()
          ? new Date(oldExpiry)
          : now;

        let newExpiry = null;

        if (plan !== "LIFETIME") {
          const months = plan === "6_MONTHS" ? 6 : 12;
          const day = base.getUTCDate();

          const target = new Date(Date.UTC(
            base.getUTCFullYear(),
            base.getUTCMonth() + months,
            1,
            base.getUTCHours(),
            base.getUTCMinutes(),
            base.getUTCSeconds(),
            base.getUTCMilliseconds()
          ));

          const lastDay = new Date(Date.UTC(
            target.getUTCFullYear(),
            target.getUTCMonth() + 1,
            0
          )).getUTCDate();

          target.setUTCDate(Math.min(day, lastDay));
          newExpiry = target.toISOString();
        }

        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS license_renewals (
            id TEXT PRIMARY KEY,
            license_id TEXT NOT NULL,
            old_plan TEXT,
            new_plan TEXT NOT NULL,
            old_expires_at TEXT,
            new_expires_at TEXT,
            renewed_at TEXT NOT NULL
          )
        `).run()
        await env.DB.prepare(`
          CREATE TRIGGER IF NOT EXISTS trg_license_renewal_history_v2
          AFTER UPDATE OF plan, expires_at ON licenses
          WHEN OLD.status='ACTIVE'
            AND NEW.status='ACTIVE'
          BEGIN
            INSERT INTO license_renewals (
              id,
              license_id,
              old_plan,
              new_plan,
              old_expires_at,
              new_expires_at,
              renewed_at
            )
            VALUES (
              lower(hex(randomblob(16))),
              OLD.id,
              OLD.plan,
              NEW.plan,
              OLD.expires_at,
              NEW.expires_at,
              strftime('%Y-%m-%dT%H:%M:%fZ','now')
            );
          END;
        `).run();

        const updateResult = await env.DB.prepare(
          `UPDATE licenses
           SET plan=?, expires_at=?
           WHERE id=?
             AND status='ACTIVE'
             AND plan IS ?
             AND expires_at IS ?`
        ).bind(
          plan,
          newExpiry,
          licenseId,
          license.plan,
          oldExpiry
        ).run();

        if (!updateResult.meta || Number(updateResult.meta.changes) < 1) {
          return reply({
            error: "License changed during renewal. Refresh and try again."
          }, 409);
        }

        return reply({
          success: true,
          licenseId,
          plan,
          expiresAt: newExpiry
        });
      }
      
            if (path === "/admin/renewal-history") {
        if (!body.licenseId) {
          return reply({ error: "License ID required" }, 400);
        }

        const license = await env.DB.prepare(
          "SELECT id FROM licenses WHERE id=?"
        ).bind(body.licenseId).first();

        if (!license) {
          return reply({ error: "License not found" }, 404);
        }

        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS license_renewals (
            id TEXT PRIMARY KEY,
            license_id TEXT NOT NULL,
            old_plan TEXT,
            new_plan TEXT NOT NULL,
            old_expires_at TEXT,
            new_expires_at TEXT,
            renewed_at TEXT NOT NULL
          )
        `).run();

        const result = await env.DB.prepare(`
          SELECT id, old_plan, new_plan, old_expires_at,
                 new_expires_at, renewed_at
          FROM license_renewals
          WHERE license_id=?
          ORDER BY renewed_at DESC
          LIMIT 100
        `).bind(license.id).all();

        return reply({
          success: true,
          renewals: result.results || []
        });
      }
      if (path === "/admin/rotate-key") {
        if (!body.licenseId) return reply({ error: "License ID required" }, 400);
        const license = await env.DB.prepare("SELECT id, status FROM licenses WHERE id=?").bind(body.licenseId).first();
        if (!license) return reply({ error: "License not found" }, 404);
        if (license.status === "REVOKED") return reply({ error: "Revoke the license before replacing its key" }, 409);
        const licenseKey = makeKey();
        await env.DB.prepare("UPDATE licenses SET license_key_hash=? WHERE id=?").bind(await sha256(licenseKey), license.id).run();
        return reply({ success: true, licenseKey, message: "Replacement key issued. Previous key is no longer valid." });
      }

      if (path === "/admin/revoke") {
        if (!body.licenseId) return reply({ error: "License ID required" }, 400);
        const result = await env.DB.prepare("UPDATE licenses SET status='REVOKED' WHERE id=?").bind(body.licenseId).run();await env.DB.prepare("UPDATE license_devices SET status='REVOKED' WHERE license_id=?").bind(body.licenseId).run();
        return result.meta.changes ? reply({ success: true }) : reply({ error: "License not found" }, 404);
      }

      if (path === "/admin/reset-device") {
        if (!body.licenseId) return reply({ error: "License ID required" }, 400);
        const license = await env.DB.prepare("SELECT id, status FROM licenses WHERE id=?").bind(body.licenseId).first();
        if (!license) return reply({ error: "License not found" }, 404);
        if (license.status === "REVOKED") return reply({ error: "Revoked license cannot be reset" }, 409);
        await env.DB.prepare("DELETE FROM license_devices WHERE license_id=?").bind(license.id).run();
        await env.DB.prepare("UPDATE licenses SET status='INACTIVE' WHERE id=?").bind(license.id).run();
        return reply({ success: true, message: "Device binding reset; existing expiry preserved." });
      }

      if (path === "/admin/history") {
        if (!body.licenseId) return reply({ error: "License ID required" }, 400);
        const license = await env.DB.prepare("SELECT id FROM licenses WHERE id=?").bind(body.licenseId).first();
        if (!license) return reply({ error: "License not found" }, 404);
        const result = await env.DB.prepare(`SELECT id, verified_at, result, device_id_hash
          FROM license_verifications WHERE license_id=? ORDER BY verified_at DESC LIMIT 500`).bind(license.id).all();
        return reply({ success: true, history: result.results || [] });
      }

      if (path === "/admin/history/delete") {
        const ids = Array.isArray(body.ids) ? [...new Set(body.ids.filter(x => typeof x === "string" && x.length <= 100))] : [];
        if (!body.licenseId || !ids.length || ids.length > 500) return reply({ error: "License ID and 1–500 history IDs required" }, 400);
        const license = await env.DB.prepare("SELECT id FROM licenses WHERE id=?").bind(body.licenseId).first();
        if (!license) return reply({ error: "License not found" }, 404);
        let deleted = 0;
        for (const id of ids) {
          const r = await env.DB.prepare("DELETE FROM license_verifications WHERE id=? AND license_id=?").bind(id, license.id).run();
          deleted += r.meta.changes || 0;
        }
        return reply({ success: true, deleted });
      }

      if (path === "/admin/delete-license") {
        if (!body.licenseId) return reply({ error: "License ID required" }, 400);
        const license = await env.DB.prepare("SELECT id FROM licenses WHERE id=?").bind(body.licenseId).first();
        if (!license) return reply({ error: "License not found" }, 404);
        await env.DB.batch([
          env.DB.prepare("DELETE FROM license_verifications WHERE license_id=?").bind(license.id),
          env.DB.prepare("DELETE FROM license_devices WHERE license_id=?").bind(license.id),
          env.DB.prepare("DELETE FROM licenses WHERE id=?").bind(license.id)
        ]);
        return reply({ success: true });
      }

      if (path === "/activate" || path === "/verify") {
        const { licenseKey, deviceId } = body;
        if (!licenseKey || !deviceId) return reply({ valid: false, error: "License key and device ID required" }, 400);
        const keyHash = await sha256(licenseKey);
        const deviceHash = await sha256(deviceId);
        const license = await env.DB.prepare("SELECT * FROM licenses WHERE license_key_hash=?").bind(keyHash).first();
        if (!license) return reply({ valid: false, error: "Invalid license" }, 404);
        if (license.status === "REVOKED") return reply({ valid: false, error: "License revoked" }, 403);

        if (path === "/activate" && license.status === "INACTIVE") {
          const alreadyUsed = await env.DB.prepare(
            `SELECT d.id
             FROM license_devices d
             JOIN licenses l ON l.id=d.license_id
             WHERE d.device_id_hash=?
               AND d.status='ACTIVE'
               AND l.status='ACTIVE'`
          ).bind(deviceHash).first();
          if (alreadyUsed) return reply({ error: "This phone already has a license" }, 403);

          // Both license_id and device_id_hash are UNIQUE in the production D1 schema.
          // Reuse a stale row instead of inserting a duplicate after revocation/reset.
          const deviceRow = await env.DB.prepare(
            "SELECT id, license_id FROM license_devices WHERE device_id_hash=?"
          ).bind(deviceHash).first();
          const licenseRow = await env.DB.prepare(
            "SELECT id, device_id_hash FROM license_devices WHERE license_id=?"
          ).bind(license.id).first();

          if (deviceRow && licenseRow && deviceRow.id !== licenseRow.id) {
            return reply({
              error: "This license has an existing device record. Reset its device binding before activation."
            }, 409);
          }

          const now = new Date();
          const startsAt = license.starts_at || now.toISOString();
          const expiresAt = license.starts_at ? license.expires_at : expiryDate(license.plan);

          if (deviceRow) {
            await env.DB.prepare(
              "UPDATE license_devices SET license_id=?, status='ACTIVE', last_verified_at=NULL WHERE id=?"
            ).bind(license.id, deviceRow.id).run();
          } else if (licenseRow) {
            await env.DB.prepare(
              "UPDATE license_devices SET device_id_hash=?, status='ACTIVE', last_verified_at=NULL WHERE id=?"
            ).bind(deviceHash, licenseRow.id).run();
          } else {
            await env.DB.prepare(`INSERT INTO license_devices (id, license_id, device_id_hash, status)
              VALUES (?, ?, ?, 'ACTIVE')`).bind(crypto.randomUUID(), license.id, deviceHash).run();
          }
          await env.DB.prepare("UPDATE licenses SET status='ACTIVE', starts_at=?, expires_at=? WHERE id=?").bind(startsAt, expiresAt, license.id).run();
          license.status = "ACTIVE";
          license.starts_at = startsAt;
          license.expires_at = expiresAt;
        }

        if (license.status !== "ACTIVE") return reply({ valid: false, error: "License inactive" }, 403);
        if (license.expires_at && Date.now() >= Date.parse(license.expires_at)) return reply({ valid: false, error: "License expired" }, 403);
        const device = await env.DB.prepare(`SELECT * FROM license_devices WHERE license_id=? AND device_id_hash=? AND status='ACTIVE'`).bind(license.id, deviceHash).first();
        if (!device) return reply({ valid: false, error: "Device not authorized or license belongs to another phone" }, 403);
        const now = new Date();
        await env.DB.prepare("UPDATE license_devices SET last_verified_at=? WHERE id=?").bind(now.toISOString(), device.id).run();
        await env.DB.prepare(`INSERT INTO license_verifications (id, license_id, verified_at, result, device_id_hash)
          VALUES (?, ?, ?, 'SUCCESS', ?)`).bind(crypto.randomUUID(), license.id, now.toISOString(), deviceHash).run();
        return reply({ valid: true, ...await signedLicense(env, license, deviceHash, now) });
      }

      return reply({ error: "Route not found" }, 404);
    } catch (error) {
      return reply({ error: "Server error", message: error.message }, 500);
    }
  }
};
