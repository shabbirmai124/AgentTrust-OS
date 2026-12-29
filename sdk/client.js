export class GatewayError extends Error {
    constructor(message, requestId) {
        super(message);
        this.requestId = requestId;
    }
}
export class AgentTrust {
    constructor(key, endpoint = 8741, timeoutMs = 30000) {
        this.key = key;
        this.timeoutMs = timeoutMs;
        if (typeof endpoint === "number" && (!Number.isInteger(endpoint) || endpoint < 1 || endpoint > 65535))
            throw Error("Invalid port");
        const url = new URL(typeof endpoint === "number" ? "http://127.0.0.1:" + endpoint : endpoint);
        if ((url.protocol !== "https:" && !(url.protocol === "http:" && url.hostname === "127.0.0.1"))
            || url.username || url.password || url.pathname !== "/" || url.search || url.hash)
            throw Error("Use HTTPS or explicit loopback HTTP");
        if (!Number.isFinite(timeoutMs) || timeoutMs < 1 || timeoutMs > 120000)
            throw Error("Invalid timeout");
        this.origin = url.origin;
    }
    async post(path, body, requestId) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), this.timeoutMs);
        try {
            const r = await fetch(this.origin + "/api/" + path, {
                method: "POST", redirect: "error", signal: controller.signal,
                headers: { "Content-Type": "application/json", Authorization: "Bearer " + this.key },
                body: JSON.stringify(body)
            });
            if (!r.headers.get("content-type")?.startsWith("application/json"))
                throw new GatewayError(r.status + " invalid response", requestId);
            const data = await r.json();
            if (!r.ok)
                throw new GatewayError(r.status + " " + (data.error || "request failed"), requestId);
            if (!data || !["allow", "review", "deny"].includes(data.decision) || typeof data.reason !== "string" ||
                !Number.isSafeInteger(data.seq) || data.seq < 1 ||
                (data.decision === "allow" ? typeof data.output !== "string" : data.output !== null))
                throw new GatewayError("Invalid decision receipt", requestId);
            return data;
        }
        catch (e) {
            if (e instanceof GatewayError)
                throw e;
            throw new GatewayError("Gateway transport or response failure", requestId);
        }
        finally {
            clearTimeout(timer);
        }
    }
    async call(tool, resource, request_id) {
        return { ...await this.post("call", { tool, resource, request_id }, request_id), request_id };
    }
    async status(request_id) { return { ...await this.post("status", { request_id }, request_id), request_id }; }
}
