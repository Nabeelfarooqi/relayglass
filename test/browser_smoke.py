"""Exercise the default fingerprint scanner and the real browser drill in CI."""

from hashlib import sha256
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory

from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait

options = webdriver.ChromeOptions()
options.add_argument("--headless=new")
options.add_argument("--no-sandbox")
options.add_argument("--disable-dev-shm-usage")
options.add_argument("--window-size=1400,1220")

with TemporaryDirectory() as output:
    options.add_experimental_option("prefs", {
        "download.default_directory": str(Path(output).resolve()),
        "download.prompt_for_download": False,
    })
    with webdriver.Chrome(service=Service(shutil.which("chromedriver")), options=options) as browser:
        def field(name):
            return browser.find_element(By.ID, name)

        wait = WebDriverWait(browser, 15)
        browser.get("http://127.0.0.1:3100/")
        wait.until(lambda _: field("drill").is_enabled())
        field("drill").click()
        wait.until(lambda _: field("evidence").is_displayed() and field("drill").is_enabled())
        assert "20 of 20 requests returned HTTP 423" in field("drill-status").text
        assert field("selected-name").text == "flagged-demo.txt"
        assert field("verdict").text == "Blocked"
        assert field("hash").text == sha256(b"QUARANTINE-LAB-FIXTURE-v1").hexdigest()
        field("check").click()
        wait.until(lambda _: "HTTP 423" in field("response").text)
        browser.execute_script("window.scrollTo(0,0)")
        assert browser.save_screenshot("gateway-preview.png")

        field("evidence").click()
        report = wait.until(lambda _: next(Path(output).glob("quarantine-drill-*.json"), None))
        data = json.loads(report.read_text(encoding="utf-8"))
        assert data["passed"] and len(data["requests"]) == 20
        field("timeline").click()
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

        browser.set_window_size(390, 844)
        assert browser.execute_script("return document.documentElement.scrollWidth <= window.innerWidth")
        field("toggle-worker").click()
        wait.until(lambda _: field("worker-state").text == "Scanner paused" and field("file").is_enabled())
        assert not field("drill").is_enabled()
        field("file").send_keys(str(Path("examples/sample-artwork.txt").resolve()))
        field("upload").click()
        wait.until(lambda _: field("selected-name").text == "sample-artwork.txt" and field("check").is_enabled())
        assert field("verdict").text == "Queued"
        path = field("request-path").text.removeprefix("GET ")
        field("check").click()
        wait.until(lambda _: "HTTP 423" in field("response").text)
        field("toggle-worker").click()
        wait.until(lambda _: field("verdict").text == "No match")
        assert field("request-path").text == "GET " + path
        browser.get("http://127.0.0.1:3100" + path)
        assert "File is quarantined" in browser.find_element(By.TAG_NAME, "body").text
        print("Chrome verified pause, upload, recovery, 20 locks, JSON and timeline exports, and mobile width.")
