"""Save/load example for quicksand.

The first run installs Requests and saves the running VM's disk state to
$QUICKSAND_HOME/sandboxes/my-save/. Subsequent runs use Sandbox.load("my-save")
to skip setup and run with the default guest network policy.
"""

import asyncio

from quicksand import NetworkPolicy, Sandbox, UbuntuSandbox, quicksand_home

save_path = quicksand_home() / "sandboxes" / "my-save"


async def main():
    # Check if we have a saved directory
    if save_path.exists():
        # Load from save - skips setup work
        print("Loading from save...")
        sandbox = Sandbox.load("my-save")
        await sandbox.start()
    else:
        # First run - do setup and save
        print("First run - setting up...")
        sandbox = UbuntuSandbox(network=NetworkPolicy.public())
        await sandbox.start()

        # Do expensive setup work
        install = await sandbox.execute("apt-get update && apt-get install -y python3-requests")
        if install.exit_code != 0:
            await sandbox.stop()
            raise RuntimeError(install.stderr)

        # Save for next time under QUICKSAND_HOME.
        await sandbox.save("my-save")
        print(f"Saved to {save_path}")

    # Use the sandbox (setup already done if loaded from save)
    result = await sandbox.execute("python3 -c 'import requests; print(requests.__version__)'")
    print(f"Requests version: {result.stdout}")

    await sandbox.stop()


asyncio.run(main())
