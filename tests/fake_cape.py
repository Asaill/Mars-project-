"""A simulated CAPE server for the tests: it answers the four REST calls that MARS uses.

It is not a sandbox. It only lets the client code (search, submit, poll, resubmit, download) be
tested without a network. The paths and reply shapes follow the CAPE v2 REST API.
"""

import re
from types import SimpleNamespace


class FakeCape:
    def __init__(self, reports=None, tasks=None, statuses=None):
        self.reports = reports or {}  # task id -> report
        self.tasks = tasks or []  # what the hash search returns
        self.statuses = statuses or {}  # task id -> list of statuses, one per poll
        self.submitted = []  # (file name, bytes)
        self.requests = []  # (method, path, headers)
        self.next_id = 100

    def reply(self, data, status=200):
        def raise_for_status():
            if status >= 400:
                import requests

                raise requests.HTTPError(f"{status}")

        return SimpleNamespace(raise_for_status=raise_for_status, json=lambda: data, status_code=status)

    def get(self, url, headers=None, timeout=None):
        path = "/" + url.split("/", 3)[3]
        self.requests.append(("GET", path, headers or {}))
        if m := re.fullmatch(r"/apiv2/tasks/search/sha256/([a-f0-9]{64})/", path):
            return self.reply({"error": False, "data": self.tasks})
        if m := re.fullmatch(r"/apiv2/tasks/status/(\d+)/", path):
            queue = self.statuses.get(int(m.group(1)), ["reported"])
            return self.reply({"error": False, "data": queue.pop(0) if len(queue) > 1 else queue[0]})
        if m := re.fullmatch(r"/apiv2/tasks/get/report/(\d+)/", path):
            task = int(m.group(1))
            if task not in self.reports:
                return self.reply({"error": True, "error_value": "Task does not exist"})
            return self.reply(self.reports[task])
        return self.reply({"error": True}, 404)

    def post(self, url, files=None, headers=None, timeout=None):
        self.requests.append(("POST", "/" + url.split("/", 3)[3], headers or {}))
        name, data = files["file"]
        self.submitted.append((name, data))
        self.next_id += 1
        return self.reply({"error": False, "data": {"task_ids": [self.next_id]}})

    def install(self, monkeypatch, cape_client):
        monkeypatch.setenv("CAPE_URL", "http://cape.invalid:8000")
        monkeypatch.setattr(cape_client.requests, "get", self.get)
        monkeypatch.setattr(cape_client.requests, "post", self.post)
        monkeypatch.setattr(cape_client.time, "sleep", lambda seconds: None)
        return self
