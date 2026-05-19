const { repositories, vulnerabilities } = require("./data");

console.log(
  `No demo scan data is seeded. Current runtime store has ${repositories.length} scanned repositories and ${vulnerabilities.length} findings.`
);
