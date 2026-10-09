"""Custom image example for quicksand.

Example for Persona 2: "I Want My Own Image"

Build a sandbox image from any Docker image or Dockerfile, then launch it by
name. Requires Docker and the dev extra:

    pip install 'quick-sandbox[qemu,dev]'

Build once (pulls the image, provisions it as a quicksand guest, and stores it
under ~/.quicksand/images/py312/):

    quicksand dev build-image python:3.12 --name py312

Or from a Dockerfile whose FROM can be anything:

    quicksand dev build-image ./Dockerfile --name my-tool

Then run this script.
"""

import asyncio

from quicksand import Sandbox


async def main():
    # "py312" resolves to ~/.quicksand/images/py312/ built by the command above.
    async with Sandbox(image="py312", memory="2G", cpus=4) as sb:
        result = await sb.execute("python --version")
        print(f"Python version: {result.stdout.strip()}")

        # The image is a full VM: install more, then save it as a new image.
        await sb.execute("pip install --quiet requests")
        await sb.save("py312-requests")

    async with Sandbox(image="py312-requests") as sb:
        result = await sb.execute("python -c 'import requests; print(requests.__version__)'")
        print(f"requests version: {result.stdout.strip()}")


asyncio.run(main())
