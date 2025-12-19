function createCard(title, content, color = "blue") {
    return `
      <div class="bg-white shadow-md rounded-xl p-5 border-l-4 border-${color}-500">
        <h2 class="text-xl font-bold mb-2 text-${color}-700">${title}</h2>
        <pre class="bg-gray-100 p-3 rounded text-sm overflow-auto">${content}</pre>
      </div>
    `;
  }
  
  function riskBadge(level) {
    const colors = {
      SAFE: "green",
      SUSPICIOUS: "yellow",
      MALICIOUS: "red"
    };
  
    return `
      <span class="px-3 py-1 rounded-full bg-${colors[level]}-100 text-${colors[level]}-700 font-semibold text-sm">
        ${level}
      </span>
    `;
  }
  
  async function analyze() {
    const ioc = document.getElementById("ioc-input").value;
  
    const res = await fetch("http://127.0.0.1:8000/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ioc })
    });
  
    const data = await res.json();
  
    // Determine risk level
    let risk = "SAFE";
    if (data.otx?.pulse_count >= 3) risk = "MALICIOUS";
    else if (data.otx?.pulse_count >= 1) risk = "SUSPICIOUS";
  
    document.getElementById("results").innerHTML = `
      <div class="bg-white p-6 rounded-xl shadow-lg space-y-6">
  
        <div class="flex justify-between items-center">
          <h2 class="text-2xl font-bold text-gray-800">Results for: ${ioc}</h2>
          ${riskBadge(risk)}
        </div>
  
        ${createCard("OTX Intelligence", JSON.stringify(data.otx, null, 2), "blue")}
        ${createCard("Shodan InternetDB", JSON.stringify(data.shodan, null, 2), "purple")}
        ${createCard("VirusTotal", JSON.stringify(data.virustotal, null, 2), "yellow")}
        ${createCard("MITRE ATT&CK Mapping", JSON.stringify(data.mitre, null, 2), "red")}
      
      </div>
    `;
  }
  