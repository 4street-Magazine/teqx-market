export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname !== "/webhook") {
      return new Response("Not found", { status: 404 });
    }

    // Meta verification (GET)
    if (request.method === "GET") {
      const mode = url.searchParams.get("hub.mode");
      const token = url.searchParams.get("hub.verify_token");
      const challenge = url.searchParams.get("hub.challenge");

      if (mode === "subscribe" && token === env.VERIFY_TOKEN) {
        return new Response(challenge, { status: 200 });
      }
      return new Response("Forbidden", { status: 403 });
    }

    // Incoming events (POST)
    if (request.method === "POST") {
      const body = await request.text();

      // Optional: verify Meta's signature if APP_SECRET is set
      if (env.APP_SECRET) {
        const sig = (request.headers.get("x-hub-signature-256") || "").replace("sha256=", "");
        const key = await crypto.subtle.importKey(
          "raw",
          new TextEncoder().encode(env.APP_SECRET),
          { name: "HMAC", hash: "SHA-256" },
          false,
          ["sign"]
        );
        const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(body));
        const expected = [...new Uint8Array(mac)]
          .map((b) => b.toString(16).padStart(2, "0"))
          .join("");
        if (sig !== expected) {
          return new Response("Invalid signature", { status: 401 });
        }
      }

      console.log("Webhook event:", body);
      return new Response("OK", { status: 200 });
    }

    return new Response("Method not allowed", { status: 405 });
  },
};

