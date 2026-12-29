"""Verify public discovery restrictions; actual scanner runs are tested independently."""
import hashlib
import importlib.util
import io
import os
import pathlib
import subprocess
import sys
import time
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient

ROOT = pathlib.Path(__file__).resolve().parents[1]
if "live_demo" not in sys.modules:
    spec = importlib.util.spec_from_file_location("live_demo", ROOT/"live-demo"/"__init__.py", submodule_search_locations=[str(ROOT/"live-demo")])
    pkg = importlib.util.module_from_spec(spec)
    sys.modules["live_demo"] = pkg
    spec.loader.exec_module(pkg)
from live_demo import discovery as d, server


def blob(path, data, mode="100644"):
    return {"path":path, "type":"blob", "mode":mode, "size":len(data), "sha":hashlib.sha1(f"blob {len(data)}\0".encode()+data).hexdigest()}


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.sha = "a"*40
        self.tree_sha = "b"*40
        self.docker = b"FROM python:3.12-slim\nUSER 10001\n"
        self.kube = b"apiVersion: v1\nkind: Pod\nmetadata: {name: demo}\n"
        self.text = b"name: CI\n"
        self.meta = {"full_name":"owner/project", "private":False,"visibility":"public"}
        self.commits = [{"sha":self.sha,"commit":{"tree":{"sha":self.tree_sha}}}]
        self.tree = {"sha":self.tree_sha,"truncated":False,"tree":[blob("Dockerfile", self.docker),blob("k8s/pod.yaml",self.kube),blob("ci.yaml",self.text),blob("link.yaml",b"/etc/passwd","120000"),blob("../evil.yaml",self.kube),blob("infra/main.tf",b"module {}"),blob(".github/hidden.yaml",self.kube),blob("charts/templates/pod.yaml",self.kube)]}

    def discover(self, supplied=None):
        content = {"Dockerfile":self.docker,"k8s/pod.yaml":self.kube,"ci.yaml":self.text}
        with patch.object(d,"github_json",side_effect=[self.meta,self.commits,self.tree]), patch.object(d,"github_get",side_effect=lambda url,*args: content[url.split(self.sha+"/",1)[1]] if supplied is None else supplied) as fetch:
            r=d.discover("owner/project")
        self.assertTrue(all(call.args[0].startswith("https://raw.githubusercontent.com/owner/project/"+self.sha+"/") for call in fetch.call_args_list))
        return r

    def test_strict_url(self):
        self.assertEqual(d.parse_repo_url("https://github.com/owner/project.git/"),"owner/project")
        for url in ("http://github.com/a/b","https://github.com.evil/a/b","https://evil@github.com/a/b","https://github.com/a/b?x=1","https://github.com/a/b/tree/main","https://github.com/a/..","https://github.com/a/%2e%2e","https://github.com:443/a/b",{},"file:///etc/passwd","https://github.com/a/b\nhttps://evil/x"):
            with self.subTest(url=url), self.assertRaises(d.PublicError): d.parse_repo_url(url)

    def test_verified_files_only(self):
        r=self.discover()
        self.assertEqual(r["commit"],self.sha)
        self.assertEqual([path for path,_ in r["files"]],["Dockerfile","k8s/pod.yaml"])
        self.assertEqual(r["terraform_files_excluded"],1)

    def test_wrong_blob_rejected(self):
        with self.assertRaisesRegex(d.PublicError,"did not match"):
            self.discover(b"changed")

    def test_nonpublic_rejected(self):
        self.meta["private"]=True
        with self.assertRaisesRegex(d.PublicError,"Only public"):
            self.discover()

    def test_truncated_rejected(self):
        self.tree["truncated"]=True
        with self.assertRaisesRegex(d.PublicError,"incomplete"):
            self.discover()

    def test_bound_and_no_supported_files(self):
        self.tree["tree"]=[blob(f"file{i}.yaml",self.kube) for i in range(d.MAX_CANDIDATES+1)]
        with self.assertRaisesRegex(d.PublicError,"Too many"):
            self.discover()
        self.tree["tree"]=[blob("main.tf",b"module {}")]
        with self.assertRaisesRegex(d.PublicError,"No supported"):
            self.discover()

    def test_oversized_candidate(self):
        self.tree["tree"][0]["size"]=d.MAX_FILE_BYTES+1
        with self.assertRaisesRegex(d.PublicError,"size limit"):
            self.discover()

    def test_optional_auth_only_on_github_api(self):
        token="github_pat_test_placeholder"
        class FakeOpener:
            def open(self, request, timeout):
                requests.append(request)
                return io.BytesIO(b"{}")
        requests=[]
        with patch.dict(os.environ,{"GITHUB_PUBLIC_READ_TOKEN":token}), patch.object(d.urllib.request,"build_opener",return_value=FakeOpener()):
            d.github_get("https://api.github.com/repos/owner/project",100,time.monotonic()+10,"application/json")
            d.github_get("https://raw.githubusercontent.com/owner/project/commit/Dockerfile",100,time.monotonic()+10,"text/plain")
            with self.assertRaises(d.PublicError):
                d.github_get("https://api.github.com.evil.test/repos/owner/project",100,time.monotonic()+10,"application/json")
        self.assertEqual(requests[0].get_header("Authorization"),"Bearer "+token)
        self.assertIsNone(requests[1].get_header("Authorization"))

    def test_anonymous_github_api_still_supported(self):
        requests=[]
        class FakeOpener:
            def open(self, request, timeout):
                requests.append(request)
                return io.BytesIO(b"{}")
        with patch.dict(os.environ,{"GITHUB_PUBLIC_READ_TOKEN":""}), patch.object(d.urllib.request,"build_opener",return_value=FakeOpener()):
            d.github_get("https://api.github.com/repos/owner/project",100,time.monotonic()+10,"application/json")
        self.assertIsNone(requests[0].get_header("Authorization"))

    def test_api_custom_job(self):
        instance=server.Demo()
        try:
            with patch.object(server,"demo",instance), patch.object(server,"run_scan",return_value={"source":{"repository":"owner/project"},"report":{"decision":"PASS"}}) as scan, TestClient(server.app) as client:
                self.assertEqual(client.post("/api/scans",json={"repository":"custom","repo_url":"https://evil.test/repo"}).status_code,400)
                self.assertEqual(len(instance.scan_times),0)
                res=client.post("/api/scans",json={"repository":"custom","repo_url":"https://github.com/owner/project"})
                self.assertEqual(res.status_code,202)
                for _ in range(100):
                    job=client.get("/api/scans/"+res.json()["id"]).json()
                    if job["status"]!="running": break
                    time.sleep(.01)
                self.assertEqual(job["status"],"done")
                scan.assert_called_once_with("custom","owner/project")
        finally:
            instance.pool.shutdown(wait=True)

    @unittest.skipUnless(sys.platform=="linux", "Linux network sandbox probe")
    def test_network_isolation(self):
        # If seccomp is unavailable the wrapper MUST fail before starting a scanner.
        cmd=[sys.executable,str(ROOT/"live-demo"/"sandbox.py"),sys.executable,"-c","import socket; socket.socket()"]
        result=subprocess.run(cmd,capture_output=True,timeout=10)
        self.assertNotEqual(result.returncode,0)
        self.assertTrue(b"Operation not permitted" in result.stderr or b"network isolation unavailable" in result.stderr)

if __name__=="__main__": unittest.main()
