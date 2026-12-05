"""Tests for `quicksand pull`, `quicksand list`, and CLI subcommand surface."""

from __future__ import annotations

import argparse
from pathlib import Path
from unittest.mock import MagicMock, patch

from quicksand.cli import list_extras, pull


class TestPullCli:
    def test_pull_oci_ref_delegates_to_pull_oci_image(self, tmp_path: Path, capsys) -> None:
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="command")
        pull.register(sub)
        args = parser.parse_args(["pull", "python:3.12-slim", "--arch", "amd64", "--force"])

        out_dir = tmp_path / "oci-cache"
        with patch("quicksand_core.qemu.oci.pull_oci_image", return_value=out_dir) as mock_oci:
            rc = pull.cmd(args)

        assert rc == 0
        mock_oci.assert_called_once_with("python:3.12-slim", arch="amd64", force=True)
        assert str(out_dir) in capsys.readouterr().out

    def test_pull_pypi_ref_delegates_to_pull_pypi_image(self, tmp_path: Path, capsys) -> None:
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="command")
        pull.register(sub)
        args = parser.parse_args(
            ["pull", "pypi://my-index.example.com/simple/quicksand-alpine==0.11.1"]
        )

        out_dir = tmp_path / "pypi-cache"
        with patch("quicksand_core.qemu.pypi.pull_pypi_image", return_value=out_dir) as mock_pypi:
            rc = pull.cmd(args)

        assert rc == 0
        mock_pypi.assert_called_once_with(
            "pypi://my-index.example.com/simple/quicksand-alpine==0.11.1",
            arch=None,
            force=False,
        )
        assert str(out_dir) in capsys.readouterr().out

    def test_pull_error_returns_nonzero(self, capsys) -> None:
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="command")
        pull.register(sub)
        args = parser.parse_args(["pull", "pypi://"])

        rc = pull.cmd(args)
        assert rc == 1
        assert "Error:" in capsys.readouterr().err

    def test_pull_rejected_credentials_and_tokens_not_leaked_to_stderr(self, capsys) -> None:
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="command")
        pull.register(sub)

        for ref in (
            "pypi://user:supersecret@index.example.com/simple/quicksand-alpine",
            "pypi://index.example.com/simple?token=supersecret/quicksand-alpine",
            "pypi://https://user:supersecret@index.example.com/simple/quicksand-alpine",
            "pypi://quicksand-alpine?token=supersecret",
        ):
            args = parser.parse_args(["pull", ref])
            rc = pull.cmd(args)
            err = capsys.readouterr().err
            assert rc == 1
            assert "Error:" in err
            assert "supersecret" not in err

    def test_pull_wheel_http_404_returns_clean_error_without_leaking_url(
        self, tmp_path: Path, capsys
    ) -> None:
        import httpx

        def _handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url == "https://corp.example.com/simple/quicksand-alpine/":
                return httpx.Response(
                    200,
                    text=(
                        '<a href="https://files.example.com/'
                        'quicksand_alpine-0.11.1-py3-none-any.whl?sig=tokensecret">'
                        "quicksand_alpine-0.11.1-py3-none-any.whl</a>"
                    ),
                )
            return httpx.Response(404)

        client = httpx.Client(transport=httpx.MockTransport(_handler))
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="command")
        pull.register(sub)
        args = parser.parse_args(
            ["pull", "pypi://corp.example.com/simple/quicksand-alpine==0.11.1", "--arch", "arm64"]
        )

        from quicksand_core.qemu.pypi import pull_pypi_image as real_pull

        try:
            with patch(
                "quicksand_core.qemu.pypi.pull_pypi_image",
                side_effect=lambda ref, **kw: real_pull(
                    ref, **kw, cache_root=tmp_path / "cache", http_client=client
                ),
            ):
                rc = pull.cmd(args)
        finally:
            client.close()

        err = capsys.readouterr().err
        assert rc == 1
        assert "HTTP 404" in err
        assert "quicksand_alpine-0.11.1-py3-none-any.whl" in err
        assert "tokensecret" not in err


class TestRemovedInstallSurface:
    def test_install_not_exported_and_list_works(self, capsys) -> None:
        import quicksand

        assert not hasattr(quicksand, "install")

        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="command")
        list_extras.register(sub)
        args = parser.parse_args(["list", "--all"])
        with patch("quicksand.cli.list_extras._print_local_images", MagicMock()):
            assert list_extras.cmd(args) == 0
        out = capsys.readouterr().out
        assert "alpine" in out
        assert "quicksand install" not in out
