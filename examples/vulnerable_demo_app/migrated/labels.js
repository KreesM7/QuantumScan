const crypto = require("node:crypto");

function label(input) {
    return crypto.createHash("sha256").update(input).digest("hex");
}

module.exports = { label };
