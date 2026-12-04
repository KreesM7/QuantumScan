// Fictional JavaScript client for the file-label service.
const crypto = require("node:crypto");

function label(input) {
    return crypto.createHash("md5").update(input).digest("hex");
}

function archiveLabel(input) {
    return crypto.createHash("sha1").update(input).digest("hex");
}

module.exports = { label, archiveLabel };
