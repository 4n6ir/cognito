"use strict";

const status = document.getElementById("status");
let pendingRequest = Promise.resolve();

function request(path, options) {
    const result = pendingRequest.then(() => fetch(path, options));
    pendingRequest = result.then(() => undefined, () => undefined);
    return result;
}

async function post(path, value) {
    const body = JSON.stringify(value);
    const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body));
    const digest = Array.from(new Uint8Array(hash), x => x.toString(16).padStart(2, "0")).join("");
    const result = await request(path, {
        method: "POST",
        headers: {"content-type": "application/json", "x-amz-content-sha256": digest},
        body,
    });
    if (!result.ok) {
        const detail = await result.json().catch(() => ({}));
        throw new Error(detail.error || "Request failed.");
    }
    return result;
}

async function refresh() {
    const result = await request("/api/overview");
    if (!result.ok) throw new Error("Unable to load IP evidence. Sign in again if your session expired.");
    const data = await result.json();
    const table = document.getElementById("ips");
    table.replaceChildren();
    document.getElementById("capacity").textContent = `${data.blocked.length} of 200 Cognito block ranges in use.`;
    for (const entry of data.ips) {
        const row = table.insertRow();
        row.insertCell().textContent = entry.ip;
        row.insertCell().textContent = entry.accounts;
        row.insertCell().textContent = entry.recommended ? "Review" : "—";
        const cell = row.insertCell();
        if (!entry.blocked || entry.managed) {
            const button = document.createElement("button");
            button.type = "button";
            button.textContent = entry.managed ? "Unblock" : "Block";
            button.addEventListener("click", async () => {
                if (!confirm(`${button.textContent} ${entry.ip}?`)) return;
                try {
                    await post(entry.managed ? "/api/unblock" : "/api/block", {ip: entry.ip});
                    status.textContent = "IP block list updated.";
                    await refresh();
                } catch (error) {
                    status.textContent = error.message;
                }
            });
            cell.append(button);
        } else {
            cell.textContent = "Managed outside this dashboard";
        }
    }
    const blocked = document.getElementById("blocked");
    blocked.replaceChildren();
    for (const cidr of data.blocked) {
        const item = document.createElement("li");
        item.textContent = cidr;
        if (data.managed.includes(cidr)) {
            const button = document.createElement("button");
            button.type = "button";
            button.textContent = "Unblock";
            button.addEventListener("click", async () => {
                if (!confirm(`Unblock ${cidr}?`)) return;
                try {
                    await post("/api/unblock", {ip: cidr.split("/")[0]});
                    status.textContent = "IP block list updated.";
                    await refresh();
                } catch (error) {
                    status.textContent = error.message;
                }
            });
            item.append(button);
        }
        blocked.append(item);
    }
}

document.getElementById("group").addEventListener("submit", async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const action = event.submitter.value;
    const username = form.elements.username.value;
    const group = form.elements.group.value;
    if (!confirm(`${action} ${username} ${action === "add" ? "to" : "from"} ${group}?`)) return;
    try {
        await post("/api/group", {username, group, action});
        status.textContent = "Group membership updated.";
    } catch (error) {
        status.textContent = error.message;
    }
});

document.getElementById("logout").addEventListener("click", async () => {
    try {
        const result = await post("/logout", {});
        const target = new URL((await result.json()).logout_url);
        if (target.origin !== "https://auth.4n6ir.com" || target.pathname !== "/logout") {
            throw new Error("Invalid sign-out URL.");
        }
        location.assign(target.href);
    } catch (error) {
        status.textContent = error.message;
    }
});
let nextUsers = null;
let usersStarted = false;
document.getElementById("more-users").addEventListener("click", async event => {
    try {
        const suffix = nextUsers ? `?token=${encodeURIComponent(nextUsers)}` : "";
        const result = await request(`/api/users${suffix}`);
        if (!result.ok) throw new Error("Unable to load users.");
        const data = await result.json();
        const list = document.getElementById("users");
        if (!usersStarted) list.replaceChildren();
        usersStarted = true;
        for (const user of data.users) {
            const item = document.createElement("li");
            const button = document.createElement("button");
            button.type = "button";
            button.textContent = `${user.email || user.username} (${user.username})`;
            button.addEventListener("click", () => {
                document.getElementById("group").elements.username.value = user.username;
                document.getElementById("events").elements.username.value = user.username;
            });
            item.append(button);
            list.append(item);
        }
        nextUsers = data.next;
        event.currentTarget.disabled = !nextUsers;
        event.currentTarget.textContent = nextUsers ? "Load more users" : "No more users";
    } catch (error) {
        status.textContent = error.message;
    }
});
document.getElementById("memberships").addEventListener("click", async () => {
    try {
        const username = document.getElementById("group").elements.username.value;
        const result = await post("/api/membership", {username});
        document.getElementById("groups").textContent = (await result.json()).groups.join(", ") || "No groups";
    } catch (error) {
        status.textContent = error.message;
    }
});
document.getElementById("events").addEventListener("submit", async event => {
    event.preventDefault();
    try {
        const result = await post("/api/events", {username: event.currentTarget.elements.username.value});
        document.getElementById("event-results").textContent = JSON.stringify(await result.json(), null, 2);
    } catch (error) {
        status.textContent = error.message;
    }
});
async function feedback() {
    const result = await request("/api/feedback");
    if (!result.ok) throw new Error("Unable to load SES feedback.");
    document.getElementById("feedback-results").textContent = JSON.stringify(await result.json(), null, 2);
}
document.getElementById("feedback").addEventListener("click", () => {
    feedback().catch(error => { status.textContent = error.message; });
});
document.getElementById("refresh").addEventListener("click", () => {
    refresh().catch(error => { status.textContent = error.message; });
    feedback().catch(error => { status.textContent = error.message; });
});
refresh().catch(error => { status.textContent = error.message; });
