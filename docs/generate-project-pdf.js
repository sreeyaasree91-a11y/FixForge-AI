const fs = require("fs");
const path = require("path");
const { jsPDF } = require("jspdf");

const root = path.resolve(__dirname, "..");
const markdownPath = path.join(__dirname, "FixForge_Project_Documentation.md");
const pdfPath = path.join(__dirname, "FixForge_Project_Documentation.pdf");
const markdown = fs.readFileSync(markdownPath, "utf8");

const doc = new jsPDF({ unit: "pt", format: "a4" });
const pageWidth = doc.internal.pageSize.getWidth();
const pageHeight = doc.internal.pageSize.getHeight();
const margin = 44;
const contentWidth = pageWidth - margin * 2;
let y = margin;

function addPageIfNeeded(height = 18) {
  if (y + height > pageHeight - margin) {
    doc.addPage();
    y = margin;
  }
}

function writeWrapped(text, options = {}) {
  const {
    font = "helvetica",
    style = "normal",
    size = 10,
    lineHeight = 14,
    color = [38, 50, 63],
    indent = 0,
    spacingAfter = 6
  } = options;

  doc.setFont(font, style);
  doc.setFontSize(size);
  doc.setTextColor(...color);
  const lines = doc.splitTextToSize(text, contentWidth - indent);
  for (const line of lines) {
    addPageIfNeeded(lineHeight);
    doc.text(line, margin + indent, y);
    y += lineHeight;
  }
  y += spacingAfter;
}

doc.setFillColor(13, 17, 23);
doc.rect(0, 0, pageWidth, pageHeight, "F");
doc.setTextColor(255, 255, 255);
doc.setFont("helvetica", "bold");
doc.setFontSize(30);
doc.text("FixForge AI", margin, 130);
doc.setFontSize(16);
doc.setFont("helvetica", "normal");
doc.text("Project Documentation", margin, 160);
doc.setFontSize(10);
doc.setTextColor(180, 190, 205);
doc.text("Enterprise DevSecOps and Vulnerability Intelligence Platform", margin, 185);
doc.text(`Workspace: ${root}`, margin, 205);
doc.addPage();
y = margin;

for (const rawLine of markdown.split(/\r?\n/)) {
  const line = rawLine.trimEnd();
  if (!line) {
    y += 4;
    continue;
  }

  if (line.startsWith("# ")) {
    addPageIfNeeded(34);
    writeWrapped(line.replace(/^# /, ""), {
      style: "bold",
      size: 22,
      lineHeight: 27,
      color: [13, 17, 23],
      spacingAfter: 12
    });
  } else if (line.startsWith("## ")) {
    addPageIfNeeded(28);
    writeWrapped(line.replace(/^## /, ""), {
      style: "bold",
      size: 15,
      lineHeight: 20,
      color: [22, 27, 34],
      spacingAfter: 8
    });
  } else if (line.startsWith("### ")) {
    writeWrapped(line.replace(/^### /, ""), {
      style: "bold",
      size: 12,
      lineHeight: 16,
      color: [48, 54, 61],
      spacingAfter: 5
    });
  } else if (line.startsWith("- ")) {
    writeWrapped(`• ${line.slice(2)}`, {
      size: 10,
      lineHeight: 14,
      color: [42, 49, 57],
      indent: 12,
      spacingAfter: 2
    });
  } else if (line.startsWith("```")) {
    y += 2;
  } else if (/^[A-Za-z]:\\|^\/|^npm|^POST|^GET|^http|^\.|^├|^└|^│|^C:\\|^AI_PROVIDER|^OLLAMA|^JWT|^PORT|^FRONTEND/.test(line)) {
    writeWrapped(line, {
      font: "courier",
      size: 8.7,
      lineHeight: 12,
      color: [60, 70, 82],
      indent: 10,
      spacingAfter: 2
    });
  } else {
    writeWrapped(line, {
      size: 10,
      lineHeight: 14,
      color: [36, 43, 52],
      spacingAfter: 5
    });
  }
}

const pageCount = doc.internal.getNumberOfPages();
for (let page = 2; page <= pageCount; page += 1) {
  doc.setPage(page);
  doc.setDrawColor(220, 225, 232);
  doc.line(margin, pageHeight - 34, pageWidth - margin, pageHeight - 34);
  doc.setFont("helvetica", "normal");
  doc.setFontSize(8);
  doc.setTextColor(100, 110, 122);
  doc.text(`FixForge AI Project Documentation • Page ${page - 1}`, margin, pageHeight - 20);
}

fs.writeFileSync(pdfPath, Buffer.from(doc.output("arraybuffer")));
console.log(pdfPath);
