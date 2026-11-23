"""Exercise the demo in Chrome against a running local gateway (CI only)."""

from pathlib import Path
import shutil
from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait

options = webdriver.ChromeOptions()
options.add_argument("--headless=new")
options.add_argument("--no-sandbox")
options.add_argument("--disable-dev-shm-usage")

with webdriver.Chrome(service=Service(shutil.which("chromedriver")), options=options) as browser:
    browser.get("http://127.0.0.1:3100/")
    browser.find_element(By.ID, "file").send_keys(str(Path("examples/sample-artwork.txt").resolve()))
    browser.find_element(By.ID, "upload").click()
    wait = WebDriverWait(browser, 10)
    wait.until(lambda d: d.find_element(By.ID, "selected-name").text == "sample-artwork.txt")
    path = browser.find_element(By.ID, "request-path").text.removeprefix("GET ")
    browser.find_element(By.ID, "check").click()
    wait.until(lambda d: "HTTP 423" in d.find_element(By.ID, "response").text)
    browser.get("http://127.0.0.1:3100" + path)
    assert "File is quarantined" in browser.find_element(By.TAG_NAME, "body").text
    print("Chrome verified the upload, measured HTTP 423, and opened the locked direct URL.")
