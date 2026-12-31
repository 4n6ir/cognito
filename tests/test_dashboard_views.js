"use strict";

const assert = require("node:assert/strict");
const {webcrypto} = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

test("view controls show one section and preserve form values", () => {
    const ids = ["blocked-view", "group-view", "health-view", "login-view", "verified-view"];
    const elements = new Map();
    const element = id => {
        if (!elements.has(id)) {
            elements.set(id, {
                hidden: false,
                listeners: {},
                addEventListener(type, listener) { this.listeners[type] = listener; },
            });
        }
        return elements.get(id);
    };
    const buttons = ids.map((id, index) => ({
        dataset: {view: id},
        attributes: {"aria-pressed": String(index === 2)},
        addEventListener(type, listener) { this.listener = listener; },
        setAttribute(name, value) { this.attributes[name] = value; },
    }));
    element("group").elements = {username: {value: "selected user"}, group: element("group-select")};
    const document = {
        getElementById: element,
        querySelectorAll: () => buttons,
    };
    const source = fs.readFileSync(path.join(__dirname, "../lambda_code/dashboard/app.js"), "utf8");
    vm.runInNewContext(source, {document, fetch: () => new Promise(() => {})});

    for (const [index, button] of buttons.entries()) {
        button.listener();
        for (const [otherIndex, other] of buttons.entries()) {
            assert.equal(other.attributes["aria-pressed"], String(index === otherIndex));
            assert.equal(element(ids[otherIndex]).hidden, index !== otherIndex);
        }
    }
    assert.equal(element("group").elements.username.value, "selected user");
});

function dashboard(fetch) {
    class Element {
        constructor() {
            this.children = [];
            this.listeners = {};
            this.dataset = {};
            this.attributes = {};
            this.value = "";
            this.hidden = false;
        }
        addEventListener(type, listener) { this.listeners[type] = listener; }
        setAttribute(name, value) { this.attributes[name] = value; }
        append(child) { this.children.push(child); }
        insertRow() { const row = new Element(); this.append(row); return row; }
        insertCell() { const cell = new Element(); this.append(cell); return cell; }
        replaceChildren() { this.children = []; this.text = ""; }
        set textContent(value) { this.text = String(value); this.children = []; }
        get textContent() { return (this.text || "") + this.children.map(child => child.textContent).join(" "); }
        click() { return this.listeners.click?.({currentTarget: this}); }
        focus() { this.focused = true; }
    }
    const elements = new Map();
    const element = id => {
        if (!elements.has(id)) elements.set(id, new Element());
        return elements.get(id);
    };
    const buttons = ["blocked-view", "group-view", "health-view", "login-view", "verified-view"].map(id => {
        const button = new Element();
        button.dataset.view = id;
        return button;
    });
    const group = new Element();
    group.value = "Beta";
    element("group").elements = {group, username: new Element()};
    element("events").elements = {username: new Element()};
    const document = {
        getElementById: element,
        createElement: () => new Element(),
        querySelectorAll: () => buttons,
        querySelector: () => buttons[1],
    };
    const source = fs.readFileSync(path.join(__dirname, "../lambda_code/dashboard/app.js"), "utf8");
    vm.runInNewContext(source, {document, fetch, URLSearchParams, crypto: webcrypto, TextEncoder, confirm: () => true});
    return {element, buttons, group};
}

test("health presents account, reputation, sample details and regional errors", async () => {
    const data = {
        "us-east-1": {
            account: {SendingEnabled: true, ProductionAccessEnabled: false, SendQuota: {SentLast24Hours: 4}},
            reputation: {bounce: {value: 0.012, time: "2026-01-01", status: "Complete"}, complaint: null},
            feedback: {
                partial: true, sample_counts: {Bounce: 1},
                sample_events: [{event_type: "Bounce", occurred_at: "2026-01-01", subtype: "Permanent",
                    recipients: ["user@example.com"], message_id: "message-1"}],
            },
        },
        "us-west-2": {account: {error: "Account unavailable"}, monitoring: {error: "Monitoring unavailable"},
            feedback: {error: "Feedback unavailable"}},
    };
    const calls = [];
    const ui = dashboard(async url => {
        calls.push(url);
        return {ok: true, json: async () => url === "/api/overview" ? {ips: [], trusted: []} : data};
    });
    await new Promise(setImmediate);
    assert.equal(calls.filter(url => url === "/api/feedback").length, 1);
    ui.buttons[2].click();
    await new Promise(setImmediate);
    assert.equal(calls.filter(url => url === "/api/feedback").length, 1);
    const text = ui.element("feedback-results").textContent;
    for (const expected of ["us-east-1", "Enabled", "Disabled", "1.2%", "Complete", "Unavailable",
        "incomplete", "Bounce", "Permanent", "user@example.com", "message-1", "us-west-2",
        "Account unavailable", "Monitoring unavailable", "Feedback unavailable"]) {
        assert.ok(text.includes(expected), `Missing ${expected}: ${text}`);
    }
});

test("group members paginate, reset on group change, and verified selection opens Groups", async () => {
    const requests = [];
    const ui = dashboard(async url => {
        requests.push(url);
        let data = {ips: [], trusted: []};
        if (url.startsWith("/api/group-members")) {
            data = url.includes("token=")
                ? {users: [{username: "second", email: "", status: "UNCONFIRMED"}], next: null}
                : {users: [{username: "first", email: "first@example.com", status: "CONFIRMED"}], next: "next+"};
        } else if (url === "/api/users") {
            data = {users: [{username: "verified", email: "verified@example.com"}], next: null};
        }
        return {ok: true, json: async () => data};
    });
    await ui.element("memberships").click();
    assert.match(ui.element("group-users").textContent, /first@example.com/);
    assert.equal(ui.element("more-members").hidden, false);
    await ui.element("more-members").click();
    assert.ok(requests.includes("/api/group-members?group=Beta&token=next%2B"));
    assert.match(ui.element("group-users").textContent, /UNCONFIRMED/);
    assert.equal(ui.element("more-members").hidden, true);
    ui.group.value = "Agent";
    ui.group.listeners.change();
    assert.equal(ui.element("group-users").children.length, 0);
    await ui.element("more-users").click();
    ui.element("users").children[0].children[0].click();
    assert.equal(ui.element("group").elements.username.value, "verified");
    assert.equal(ui.element("events").elements.username.value, "verified");
    assert.equal(ui.element("group").elements.username.focused, true);
    assert.equal(ui.element("group-view").hidden, false);
    assert.equal(ui.element("verified-view").hidden, true);
});

test("logins present sign-in details, regional errors, and empty results", async () => {
    let response = {
        "us-east-1": [{
            time: "2026-01-01",
            context: {IpAddress: "192.0.2.1", DeviceName: "Browser", City: "Example"},
            risk: {RiskLevel: "LOW", RiskDecision: "NoRisk", CompromisedCredentialsDetected: false},
        }],
        "us-west-2": {error: "Sign-in events unavailable in this Region."},
    };
    const ui = dashboard(async url => ({
        ok: true,
        json: async () => url === "/api/overview" ? {ips: [], trusted: []} : response,
    }));
    const form = ui.element("events");
    form.elements.username.value = "user";
    await form.listeners.submit({preventDefault() {}, currentTarget: form});
    const text = ui.element("event-results").textContent;
    for (const expected of ["us-east-1", "2026-01-01", "IP Address", "192.0.2.1", "Browser",
        "Example", "Risk Level", "LOW", "NoRisk", "false", "us-west-2", "Sign-in events unavailable"]) {
        assert.ok(text.includes(expected), `Missing ${expected}: ${text}`);
    }
    response = {"us-east-1": [], "us-west-2": []};
    await form.listeners.submit({preventDefault() {}, currentTarget: form});
    assert.match(ui.element("event-results").textContent, /No successful sign-ins/);
    assert.doesNotMatch(ui.element("event-results").textContent, /192\.0\.2\.1/);
});

test("blocked IPs show expiration and only the trust action", async () => {
    const ui = dashboard(async (url, options) => {
        return {ok: true, json: async () => url === "/api/overview" ? {
            ips: [{ip: "8.8.8.8",
                blocked_at: 500, last_expires: 1000, can_trust: true}],
            trusted: [],
        } : {ok: true}};
    });
    await new Promise(setImmediate);
    const row = ui.element("ips").children[0];
    assert.match(row.textContent, /8\.8\.8\.8/);
    assert.equal(row.children.length, 4);
    assert.match(row.textContent, /1970-01-01 00:08:20 UTC/);
    assert.match(row.textContent, /1970-01-01 00:16:40 UTC/);
    assert.equal(row.children[3].children[0].children.length, 1);
    assert.equal(row.children[3].children[0].children[0].textContent, "Trust");
    assert.doesNotMatch(row.textContent, /Unblock/);
});

test("trusted button persists trust and remove trust requests reconciliation", async () => {
    let trusted = false;
    const calls = [];
    const ui = dashboard(async (url, options) => {
        calls.push([url, options]);
        if (url === "/api/trust") trusted = true;
        if (url === "/api/untrust") trusted = false;
        return {ok: true, json: async () => url === "/api/overview" ? {
            ips: trusted ? [] : [{ip: "8.8.8.8",
                blocked_at: null, last_expires: 1000, can_trust: true}],
            trusted: trusted ? [{ip: "8.8.8.8", expires: 2000}] : [],
        } : {ok: true}};
    });
    await new Promise(setImmediate);
    const row = ui.element("ips").children[0];
    assert.match(row.textContent, /Unavailable/);
    await row.children[3].children[0].children[0].click();
    assert.ok(calls.some(([url]) => url === "/api/trust"));
    assert.match(ui.element("trusted").textContent, /8\.8\.8\.8/);
    assert.match(ui.element("trusted").textContent, /Expires 1970-01-01 00:33:20 UTC/);
    await ui.element("trusted").children[0].children[0].click();
    assert.ok(calls.some(([url]) => url === "/api/untrust"));
    assert.equal(ui.element("trusted").children.length, 0);
});
