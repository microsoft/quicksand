"""Custom image example for quicksand.

Example for Persona 2: "I Want My Own Image"

Build a sandbox image from any Docker image or Dockerfile, then launch it by
name. Requires Docker and the dev extra:

    pip install 'quick-sandbox[dev]'

Build once (exports the container filesystem into a pristine ext4 qcow2 booted
with quicksand-kernel, stored under ~/.quicksand/images/py312/):

    quicksand dev build-image python:3.12 --name py312

Note: if you don't need a custom Dockerfile, you can also pass
``image="docker://python:3.12"`` directly to ``Sandbox()`` with zero Docker
required (only ``quick-sandbox``).

Or from a Dockerfile whose FROM can be anything:

    quicksand dev build-image ./Dockerfile --name my-tool

Then run this script.
"""

import asyncio

from quicksand import PUBLIC, Egress, NetworkPolicy, Sandbox


async def main():
    # "py312" resolves to ~/.quicksand/images/py312/ built by the command above.
    # Allow public internet egress for the install step so pip can reach PyPI.
    async with Sandbox(
        image="py312",
        memory="2G",
        cpus=4,
        network=NetworkPolicy(Egress.allow(PUBLIC)),
    ) as sb:
        result = await sb.execute("python --version")
        print(f"Python version: {result.stdout.strip()}")

        # The image is a full VM: install more, then save it as a new image.
        install = await sb.execute("pip install --quiet requests")
        if install.exit_code != 0:
            raise RuntimeError(f"pip install failed: {install.stderr}")
        await sb.save("py312-requests")

    async with Sandbox(image="py312-requests") as sb:
        result = await sb.execute("python -c 'import requests; print(requests.__version__)'")
        print(f"requests version: {result.stdout.strip()}")


asyncio.run(main())
