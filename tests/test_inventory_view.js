"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const {filterAndSort} = require("../static/inventory_view.js");

const records = [
    {
        observation_id: 1,
        ip_address: "192.168.10.20",
        hostname: "workstation-a",
        classification: "COMPUTER",
        reachability: "REACHABLE",
        associated_ip_ranges: ["Office LAN"],
        latest_collection_attempt: {status: "SUCCESS"},
    },
    {
        observation_id: 2,
        ip_address: "192.168.10.3",
        hostname: "printer-a",
        classification: "OTHER_DEVICE",
        reachability: "NO_RESPONSE",
        associated_ip_ranges: ["Print VLAN"],
        latest_collection_attempt: null,
    },
    {
        observation_id: 3,
        ip_address: "10.0.0.2",
        hostname: null,
        classification: "UNKNOWN",
        reachability: "REACHABLE",
        associated_ip_ranges: ["Office LAN"],
        latest_collection_attempt: {status: "ACCESS_DENIED"},
    },
];

test("search includes related range names and is case-insensitive", () => {
    assert.deepEqual(filterAndSort(records, {query: "office lan"}).map(item => item.observation_id), [1, 3]);
});

test("classification, reachability, and collection status filters combine", () => {
    assert.deepEqual(filterAndSort(records, {
        filters: {classification: "COMPUTER", reachability: "REACHABLE", collection_status: "SUCCESS"},
    }).map(item => item.observation_id), [1]);
    assert.deepEqual(filterAndSort(records, {filters: {collection_status: "NOT_COLLECTED"}}).map(item => item.observation_id), [2]);
});

test("sorting uses numeric-aware comparison and supports descending order", () => {
    assert.deepEqual(filterAndSort(records, {sortKey: "ip_address"}).map(item => item.ip_address), [
        "10.0.0.2", "192.168.10.3", "192.168.10.20",
    ]);
    assert.deepEqual(filterAndSort(records, {sortKey: "observation_id", sortDirection: "desc"}).map(item => item.observation_id), [3, 2, 1]);
});