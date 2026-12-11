"""Exercise the default fingerprint scanner and the real browser drill in CI."""

from hashlib import sha256
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from urllib.request import urlopen

from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait

options = webdriver.ChromeOptions()
options.add_argument("--headless=new")
options.add_argument("--no-sandbox")
options.add_argument("--disable-dev-shm-usage")
options.add_argument("--window-size=1400,1220")

base_url = "http://127.0.0.1:3100"


def soc_state():
    with urlopen(base_url + "/api/soc/report", timeout=10) as response:
        return json.load(response)


def completed_report(_):
    state = soc_state()
    job = state.get("job") or {}
    assert job.get("status") != "error", f"Wazuh replay failed: {job.get('message', job)}"
    return state.get("report") if job.get("status") != "running" else False


with TemporaryDirectory() as output:
    options.add_experimental_option("prefs", {
        "download.default_directory": str(Path(output).resolve()),
        "download.prompt_for_download": False,
    })
    with webdriver.Chrome(service=Service(shutil.which("chromedriver")), options=options) as browser:
        def field(name):
            return browser.find_element(By.ID, name)

        def click(element):
            browser.execute_script("arguments[0].scrollIntoView({block:'center',behavior:'instant'})", element)
            element.click()

        def at_top():
            browser.execute_script("window.scrollTo({top:0,behavior:'instant'})")
            wait.until(lambda _: browser.execute_script("return window.scrollY === 0"))

        browser.execute_cdp_cmd("Emulation.setEmulatedMedia", {
            "features": [{"name": "prefers-reduced-motion", "value": "reduce"}]
        })
        wait = WebDriverWait(browser, 15)
        browser.get(base_url)
        assert browser.title == "Relayglass | Quarantine Console"
        assert browser.find_element(By.LINK_TEXT, "Relayglass").accessible_name == "Relayglass overview"
        assert soc_state()["report"] is None
        wait.until(lambda _: "awaiting replay" in field("wazuh-state").text.lower())
        wait.until(lambda _: field("drill").is_enabled())
        click(field("open-guide"))
        wait.until(lambda _: field("operator-guide").is_displayed())
        assert "queue is empty" in field("operator-brief").text.lower()
        click(field("close-guide"))
        wait.until(lambda _: not field("operator-guide").is_displayed())
        wait.until(lambda _: field("drill").is_enabled())
        click(field("drill"))
        wait.until(lambda _: field("evidence").is_displayed() and field("drill").is_enabled())
        assert "20 of 20 requests returned HTTP 423" in field("drill-status").text
        assert field("selected-name").text == "flagged-demo.txt"
        assert field("verdict").text == "Blocked"
        assert field("hash").text == sha256(b"QUARANTINE-LAB-FIXTURE-v1").hexdigest()
        click(field("check"))
        wait.until(lambda _: "HTTP 423" in field("response").text)

        click(field("evidence"))
        report = wait.until(lambda _: next(Path(output).glob("quarantine-drill-*.json"), None))
        data = json.loads(report.read_text(encoding="utf-8"))
        assert data["passed"] and len(data["requests"]) == 20
        click(field("timeline"))
        timeline_file = report.with_suffix(".md")
        wait.until(lambda _: timeline_file.exists())
        timeline = timeline_file.read_text(encoding="utf-8")
        assert "Authorized simulation" in timeline and "20 of 20" in timeline
        assert "data.qg_file_id" in timeline and "rule.id:110504" in timeline
        assert "does not verify Wazuh alerts" in timeline
        rows = [line for line in timeline.splitlines() if line.startswith("| 20")]
        expected_times = [event["at"] for f in data["files"] for event in f["history"]]
        expected_times.extend(r["at"] for r in data["requests"])
        assert [line.split(" | ")[0][2:] for line in rows] == sorted(expected_times)
        assert {f["name"]: f["scan"]["status"] for f in data["files"]} == {
            "artwork.txt": "no_match", "flagged-demo.txt": "blocked"
        }
        for sample in data["files"]:
            assert sample["history"] and len(sample["sha256"]) == 64
            assert sample["id"] in timeline and sample["sha256"] in timeline
            for event in sample["history"]:
                assert any(event["event"] in row and sample["id"] in row for row in rows)
            for phase in ["paused", "recovered"]:
                checks = [r for r in data["requests"] if r["id"] == sample["id"] and r["phase"] == phase]
                assert len(checks) == 5 and all(r["status"] == 423 and r["at"] for r in checks)
                assert sum(sample["id"] in row and phase in row and "HTTP 423" in row for row in rows) == 5

        click(field("open-guide"))
        wait.until(lambda _: "20 of 20 download requests" in field("operator-brief").text)
        click(field("close-guide"))

        # Start the real Wazuh manager through the same console button used on a PC.
        click(browser.find_element(By.CSS_SELECTOR, "nav a[href='#wazuh']"))
        wait.until(lambda _: field("run-wazuh").is_enabled())
        click(field("run-wazuh"))
        replay = WebDriverWait(browser, 270, poll_frequency=0.8).until(completed_report)
        assert replay["engine"] == "Wazuh" and replay["generatedAt"]
        files_by_id = {sample["id"]: sample for sample in data["files"]}
        assert set(files_by_id) == {file["id"] for file in replay["files"]}
        wait.until(lambda _: "replay complete" in field("wazuh-state").text.lower())
        for file in replay["files"]:
            sample = files_by_id[file["id"]]
            rules = {row["rule"] for row in file["rows"]}
            assert 110504 in rules
            assert (110501 in rules) == (sample["scan"]["status"] == "blocked")
            selector = f"#wazuh-files button[data-id='{file['id']}']"
            click(wait.until(lambda _: browser.find_element(By.CSS_SELECTOR, selector)))
            wait.until(lambda _: file["id"] in field("wazuh-selected").text)
            for rule in {110504, 110501} & rules:
                row = browser.find_element(By.CSS_SELECTOR, f"#wazuh-rows tr[data-rule='{rule}']")
                assert row.is_displayed() and str(rule) in row.text
            click(field("inspect-wazuh-file"))
            wait.until(lambda _: file["id"] in field("selected-id").text)
            assert field("selected-name").text == sample["name"]

        click(field("open-guide"))
        wait.until(lambda _: "2 of 2 files and a signature match on 1" in field("operator-brief").text)
        click(field("close-guide"))
        at_top()
        assert browser.execute_async_script("""
            const done = arguments[0], hero = new Image(), icon = new Image();
            hero.src = '/workshop.webp';
            icon.src = document.querySelector('link[rel="icon"]').href;
            Promise.all([hero.decode(), icon.decode()]).then(
                () => done(hero.naturalWidth > 0 && icon.naturalWidth >= 32), () => done(false));
        """)
        assert browser.save_screenshot("gateway-preview.png")
        browser.execute_cdp_cmd("Emulation.setDeviceMetricsOverride", {
            "width": 390, "height": 844, "deviceScaleFactor": 1, "mobile": True
        })
        at_top()
        assert browser.execute_script("return window.innerWidth") == 390
        assert browser.execute_script("return document.documentElement.scrollWidth <= window.innerWidth")
        assert browser.save_screenshot("gateway-mobile.png")
        click(field("toggle-worker"))
        wait.until(lambda _: field("worker-state").text == "Scanner paused" and field("file").is_enabled())
        assert not field("drill").is_enabled()
        field("file").send_keys(str(Path("examples/sample-artwork.txt").resolve()))
        click(field("upload"))
        wait.until(lambda _: field("selected-name").text == "sample-artwork.txt" and field("check").is_enabled())
        assert field("verdict").text == "Queued"
        path = field("request-path").text.removeprefix("GET ")
        click(field("check"))
        wait.until(lambda _: "HTTP 423" in field("response").text)
        click(field("toggle-worker"))
        wait.until(lambda _: field("verdict").text == "No match")
        assert field("request-path").text == "GET " + path
        browser.get(base_url + path)
        assert "File is quarantined" in browser.find_element(By.TAG_NAME, "body").text
        print("Chrome verified the guide, drill, exports, real Wazuh findings, and direct denial on mobile.")
