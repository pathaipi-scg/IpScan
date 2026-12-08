(function (root, factory) {
    const api = factory();
    if (typeof module === "object" && module.exports) module.exports = api;
    if (root) root.IpScanInventoryView = api;
})(typeof globalThis === "object" ? globalThis : this, function () {
    "use strict";

    function searchableText(record) {
        return Object.values(record).map(value => {
            if (value == null) return "";
            return Array.isArray(value) ? value.join(" ") : typeof value === "object" ? JSON.stringify(value) : String(value);
        }).join(" ").toLocaleLowerCase();
    }

    function filterAndSort(records, options = {}) {
        const query = String(options.query || "").trim().toLocaleLowerCase();
        const filters = options.filters || {};
        const filtered = records.filter(record => {
            if (query && !searchableText(record).includes(query)) return false;
            for (const [key, expected] of Object.entries(filters)) {
                if (!expected) continue;
                const actual = key === "collection_status"
                    ? record.latest_collection_attempt?.status || "NOT_COLLECTED"
                    : record[key];
                if (String(actual ?? "").toLocaleUpperCase() !== String(expected).toLocaleUpperCase()) return false;
            }
            return true;
        });
        const key = options.sortKey;
        if (!key) return filtered;
        const getValue = (record, path) => path.split(".").reduce((value, part) => value == null ? null : value[part], record);
        const direction = options.sortDirection === "desc" ? -1 : 1;
        return filtered.map((record, index) => ({record, index})).sort((left, right) => {
            const first = getValue(left.record, key);
            const second = getValue(right.record, key);
            if (first == null || second == null) {
                if (first == null && second == null) return left.index - right.index;
                return (first == null ? 1 : -1) * direction;
            }
            const firstNumber = Number(first);
            const secondNumber = Number(second);
            const comparison = Number.isFinite(firstNumber) && Number.isFinite(secondNumber)
                ? firstNumber - secondNumber
                : String(first).localeCompare(String(second), undefined, {numeric: true, sensitivity: "base"});
            return comparison === 0 ? left.index - right.index : comparison * direction;
        }).map(item => item.record);
    }

    return {filterAndSort};
});