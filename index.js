const GRAPH = "https://graph.facebook.com/v21.0";

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname !== "/webhook") {
      return new Response("Not found", { status: 404 });
    }

    // Meta verification
    if (request.method === "GET") {
      const mode = url.searchParams.get("hub.mode");
      const token = url.searchParams.get("hub.verify_token");
      const challenge = url.searchParams.get("hub.challenge");
      if (mode === "subscribe" && token === env.VERIFY_TOKEN) {
        return new Response(challenge, { status: 200 });
      }
      return new Response("Forbidden", { status: 403 });
    }

    // Incoming events
    if (request.method === "POST") {
      const body = await request.text();

      if (env.APP_SECRET && !(await validSignature(request, body, env.APP_SECRET))) {
        return new Response("Invalid signature", { status: 401 });
      }

      let payload;
      try {
        payload = JSON.parse(body);
      } catch {
        return new Response("Bad request", { status: 400 });
      }

      // Reply to Meta immediately, process in the background
      ctx.waitUntil(handleEvents(payload, env));
      return new Response("EVENT_RECEIVED", { status: 200 });
    }

    return new Response("Method not allowed", { status: 405 });
  },
};

async function handleEvents(payload, env) {
  if (payload.object !== "page") return;

  for (const entry of payload.entry || []) {
    const pageId = entry.id;

    // "standby" = a human currently holds the thread, so the bot stays quiet
    for (const ev of entry.standby || []) {
      console.log("Standby event (bot silent):", pageId, ev.sender?.id);
    }

    for (const ev of entry.messaging || []) {
      const psid = ev.sender?.id;
      if (!psid) continue;

      // Ignore echoes of messages the Page itself sent
      if (ev.message?.is_echo) continue;

      const token = await getPageToken(pageId, env);
      if (!token) {
        console.log("No token for page", pageId);
        continue;
      }

      if (ev.message?.text) {
        await sendText(psid, "Hi! Thanks for your message. This is TeQx Market bot.", token);
      } else if (ev.postback) {
        await sendText(psid, "You tapped: " + (ev.postback.title || ev.postback.payload), token);
      }
    }
  }
}

// Later: look up each client's token from KV or D1 by page ID
async function getPageToken(pageId, env) {
  return env.PAGE_ACCESS_TOKEN || null;
}

async function sendText(psid, text, token) {
  const res = await fetch(`${GRAPH}/me/messages?access_token=${token}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      recipient: { id: psid },
      messaging_type: "RESPONSE",
      message: { text },
    }),
  });
  if (!res.ok) console.log("Send failed:", res.status, await res.text());
}

async function validSignature(request, body, secret) {
  const sig = (request.headers.get("x-hub-signature-256") || "").replace("sha256=", "");
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(body));
  const expected = [...new Uint8Array(mac)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return sig === expected;
}
