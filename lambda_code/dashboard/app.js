"use strict";

const status = document.getElementById("status");
let pendingRequest = Promise.resolve();
let healthLoaded = false;

const viewButtons = document.querySelectorAll("[data-view]");
for (const button of viewButtons) {
    button.addEventListener("click", () => {
        for (const viewButton of viewButtons) {
            const selected = viewButton === button;
            viewButton.setAttribute("aria-pressed", String(selected));
            document.getElementById(viewButton.dataset.view).hidden = !selected;
        }
        if (button.dataset.view === "health-view") loadHealth();
    });
}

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
    document.getElementById("capacity").textContent = `${data.ips.length} of 200 Cognito block addresses in use.`;
    const formatTime = value => value == null ? "Unavailable"
        : new Date(value * 1000).toISOString().replace("T", " ").replace(".000Z", " UTC");
    for (const entry of data.ips) {
        const row = table.insertRow();
        row.insertCell().textContent = entry.ip;
        row.insertCell().textContent = formatTime(entry.blocked_at);
        row.insertCell().textContent = formatTime(entry.last_expires);
        const cell = row.insertCell();
        const actions = document.createElement("div");
        actions.className = "ip-actions";
        cell.append(actions);
        if (entry.can_trust) {
            const button = document.createElement("button");
            button.type = "button";
            button.className = "trust";
            button.textContent = "Trust";
            button.addEventListener("click", async () => {
                if (!confirm(`Trust ${entry.ip} for 30 days? It will be excluded from automatic blocking during that time.`)) return;
                try {
                    await post("/api/trust", {ip: entry.ip});
                    status.textContent = "IP added to Trusted IPs.";
                    await refresh();
                } catch (error) {
                    status.textContent = error.message;
                }
            });
            actions.append(button);
        }
        if (!entry.can_trust) {
            cell.textContent = "External range";
        }
    }
    const trusted = document.getElementById("trusted");
    trusted.replaceChildren();
    for (const {ip, expires} of data.trusted) {
        const item = document.createElement("li");
        item.textContent = `${ip} — Expires ${formatTime(expires)}`;
        const button = document.createElement("button");
        button.type = "button";
        button.textContent = "Remove trust";
        button.addEventListener("click", async () => {
            if (!confirm(`Remove trust for ${ip}? It may be blocked again immediately.`)) return;
            try {
                await post("/api/untrust", {ip});
                status.textContent = "IP removed from Trusted IPs.";
                await refresh();
            } catch (error) {
                status.textContent = error.message;
            }
        });
        item.append(button);
        trusted.append(item);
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
        resetGroupMembers();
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
    const button = event.currentTarget;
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
                document.querySelector('[data-view="group-view"]').click();
                document.getElementById("group").elements.username.focus();
            });
            item.append(button);
            list.append(item);
        }
        nextUsers = data.next;
        button.disabled = !nextUsers;
        button.textContent = nextUsers ? "Load more users" : "No more users";
    } catch (error) {
        status.textContent = error.message;
    }
});
let nextGroupToken = null;
let groupVersion = 0;
const groupSelect = document.getElementById("group").elements.group;
const moreMembers = document.getElementById("more-members");

function resetGroupMembers() {
    groupVersion++;
    nextGroupToken = null;
    document.getElementById("groups").textContent = "";
    document.getElementById("group-users").replaceChildren();
    moreMembers.hidden = true;
}

async function loadGroupMembers(append) {
    const group = groupSelect.value;
    if (!append) resetGroupMembers();
    const version = groupVersion;
    const params = new URLSearchParams({group});
    if (append && nextGroupToken) params.set("token", nextGroupToken);
    const button = document.getElementById("memberships");
    button.disabled = true;
    moreMembers.disabled = true;
    try {
        const result = await request(`/api/group-members?${params}`);
        if (!result.ok) throw new Error("Unable to load group users.");
        const data = await result.json();
        if (version !== groupVersion) return;
        const list = document.getElementById("group-users");
        for (const user of data.users) {
            const item = document.createElement("li");
            item.textContent = `${user.email || user.username} (${user.username}) — ${user.status}`;
            list.append(item);
        }
        nextGroupToken = data.next;
        moreMembers.hidden = !nextGroupToken;
        document.getElementById("groups").textContent = list.children.length
            ? `Users in ${group}:`
            : nextGroupToken ? `No users in this page for ${group}; load more.` : `No users found in ${group}.`;
    } catch (error) {
        if (version === groupVersion) status.textContent = error.message;
    } finally {
        button.disabled = false;
        moreMembers.disabled = false;
    }
}
groupSelect.addEventListener("change", resetGroupMembers);
document.getElementById("memberships").addEventListener("click", () => loadGroupMembers(false));
moreMembers.addEventListener("click", () => loadGroupMembers(true));
document.getElementById("events").addEventListener("submit", async event => {
    event.preventDefault();
    try {
        const result = await post("/api/events", {username: event.currentTarget.elements.username.value});
        const data = await result.json();
        const container = document.getElementById("event-results");
        container.replaceChildren();
        for (const [region, events] of Object.entries(data)) {
            const card = document.createElement("div");
            card.className = "result-card";
            addText(card, "h3", region);
            if (events.error) {
                addText(card, "p", events.error);
            } else if (!events.length) {
                addText(card, "p", "No successful sign-ins in the events returned.");
            } else {
                for (const signin of events) {
                    addText(card, "h4", signin.time || "Time unavailable");
                    const details = document.createElement("dl");
                    const fields = {...signin.context, ...signin.risk};
                    if (!Object.keys(fields).length) {
                        addText(card, "p", "No sign-in details available.");
                    } else {
                        for (const [name, value] of Object.entries(fields)) {
                            const label = name.replace(/([a-z])([A-Z])/g, "$1 $2")
                                .replace(/^Ip /, "IP ");
                            addDetail(details, label, value == null ? "Unavailable"
                                : typeof value === "object" ? JSON.stringify(value) : String(value));
                        }
                        card.append(details);
                    }
                }
            }
            container.append(card);
        }
    } catch (error) {
        status.textContent = error.message;
    }
});
async function feedback() {
    const result = await request("/api/feedback");
    if (!result.ok) throw new Error("Unable to load SES feedback.");
    const data = await result.json();
    const container = document.getElementById("feedback-results");
    container.replaceChildren();
    for (const [region, regional] of Object.entries(data)) {
        const card = document.createElement("div");
        card.className = "result-card";
        addText(card, "h3", region);
        addText(card, "h4", "Account");
        const account = regional.account || {};
        if (account.error) {
            addText(card, "p", account.error);
        } else {
            const details = document.createElement("dl");
            const enabled = value => value === true ? "Enabled" : value === false ? "Disabled" : "Unavailable";
            addDetail(details, "Sending", enabled(account.SendingEnabled));
            addDetail(details, "Production access", enabled(account.ProductionAccessEnabled));
            addDetail(details, "Enforcement", account.EnforcementStatus ?? "Unavailable");
            const quota = account.SendQuota || {};
            addDetail(details, "Sent in last 24 hours", quota.SentLast24Hours ?? "Unavailable");
            addDetail(details, "24-hour sending limit", quota.Max24HourSend ?? "Unavailable");
            addDetail(details, "Sending rate per second", quota.MaxSendRate ?? "Unavailable");
            card.append(details);
        }
        addText(card, "h4", "Reputation (latest hourly sample)");
        if (regional.monitoring?.error) {
            addText(card, "p", regional.monitoring.error);
        } else {
            const details = document.createElement("dl");
            for (const [key, label] of [["bounce", "Bounce rate"], ["complaint", "Complaint rate"]]) {
                const metric = regional.reputation?.[key];
                const value = typeof metric?.value === "number"
                    ? `${(metric.value * 100).toLocaleString(undefined, {maximumFractionDigits: 4})}% (${metric.time || "time unavailable"}; ${metric.status || "status unavailable"})`
                    : "Unavailable";
                addDetail(details, label, value);
            }
            card.append(details);
        }
        addText(card, "h4", "Feedback sample (90 days)");
        const sample = regional.feedback;
        if (!sample) {
            addText(card, "p", "Feedback unavailable in this Region.");
        } else if (sample.error) {
            addText(card, "p", sample.error);
        } else {
            addText(card, "p", sample.partial
                ? "More records exist; these counts and events are incomplete."
                : "Counts and events are from the records sampled.");
            const counts = Object.entries(sample.sample_counts || {});
            if (counts.length) {
                const details = document.createElement("dl");
                for (const [type, count] of counts) addDetail(details, type, count);
                card.append(details);
            } else {
                addText(card, "p", "No events in this sample.");
            }
            const events = sample.sample_events || [];
            if (events.length) {
                addText(card, "h4", "Recent events in sample");
                const list = document.createElement("ul");
                for (const event of events) {
                    const item = document.createElement("li");
                    addText(item, "strong", `${event.event_type || "Unknown"} — ${event.occurred_at || "time unavailable"}`);
                    addText(item, "div", `Details: ${event.subtype || "Unavailable"}`);
                    addText(item, "div", `Recipients: ${event.recipients?.join(", ") || "Unavailable"}`);
                    addText(item, "div", `Message ID: ${event.message_id || "Unavailable"}`);
                    list.append(item);
                }
                card.append(list);
            }
        }
        container.append(card);
    }
}
function addText(parent, tag, text) {
    const element = document.createElement(tag);
    element.textContent = text;
    parent.append(element);
}
function addDetail(list, label, value) {
    addText(list, "dt", label);
    addText(list, "dd", value);
}
document.getElementById("feedback").addEventListener("click", () => {
    feedback().then(() => { healthLoaded = true; }).catch(error => { status.textContent = error.message; });
});
document.getElementById("refresh").addEventListener("click", () => {
    refresh().catch(error => { status.textContent = error.message; });
});
function loadHealth() {
    if (healthLoaded) return;
    healthLoaded = true;
    feedback().catch(error => {
        healthLoaded = false;
        status.textContent = error.message;
    });
}
loadHealth();
refresh().catch(error => { status.textContent = error.message; });
