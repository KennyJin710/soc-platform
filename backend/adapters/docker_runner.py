"""Docker container execution engine — isolated tool execution."""

import logging
import subprocess
import uuid

logger = logging.getLogger(__name__)


class DockerRunner:
    """Execute security tools inside Docker containers for isolation."""

    DEFAULT_NETWORK = "isolated_tools"

    def __init__(self, docker_cmd: str = "docker"):
        self.docker_cmd = docker_cmd

    def run_container(
        self,
        image: str,
        command: list[str],
        timeout: int = 1800,
        network: str | None = None,
        volumes: dict[str, str] | None = None,
        env: dict[str, str] | None = None,
        extra_args: list[str] | None = None,
    ) -> dict:
        """Run a Docker container and return output.

        Args:
            image: Docker image name
            command: Command to run inside container
            timeout: Max execution time in seconds
            network: Docker network name (default: isolated_tools)
            volumes: Host path -> container path mapping
            env: Environment variables
            extra_args: Additional docker run arguments

        Returns:
            {"stdout": str, "stderr": str, "returncode": int, "container_id": str}
        """
        container_name = f"soc_tool_{uuid.uuid4().hex[:12]}"
        network = network or self.DEFAULT_NETWORK

        # Ensure network exists
        self.create_isolated_network(network)

        cmd = [
            self.docker_cmd, "run",
            "--rm",
            "--name", container_name,
            "--network", network,
        ]

        if extra_args:
            cmd.extend(extra_args)

        if volumes:
            for host_path, container_path in volumes.items():
                cmd.extend(["-v", f"{host_path}:{container_path}"])

        if env:
            for k, v in env.items():
                cmd.extend(["-e", f"{k}={v}"])

        cmd.extend([image] + command)

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return {
                "stdout": result.stdout,
                "stderr": result.stderr,
                "returncode": result.returncode,
                "container_id": container_name,
            }
        except subprocess.TimeoutExpired:
            logger.warning("Container %s timed out after %ds", container_name, timeout)
            self.cleanup_container(container_name)
            return {
                "stdout": "",
                "stderr": f"Timeout after {timeout}s",
                "returncode": -1,
                "container_id": container_name,
            }
        except Exception as e:
            logger.error("Docker run failed: %s", e)
            return {
                "stdout": "",
                "stderr": str(e),
                "returncode": -1,
                "container_id": container_name,
            }

    def create_isolated_network(self, network: str) -> None:
        """Create an isolated Docker network if it doesn't exist."""
        result = subprocess.run(
            [self.docker_cmd, "network", "inspect", network],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            subprocess.run(
                [self.docker_cmd, "network", "create", "--internal", network],
                capture_output=True,
                text=True,
            )

    def cleanup_container(self, container_name: str) -> None:
        """Force-remove a container."""
        subprocess.run(
            [self.docker_cmd, "rm", "-f", container_name],
            capture_output=True,
            text=True,
            timeout=10,
        )

    def pull_image(self, image: str) -> bool:
        """Pull a Docker image. Returns True on success."""
        result = subprocess.run(
            [self.docker_cmd, "pull", image],
            capture_output=True,
            text=True,
            timeout=300,
        )
        return result.returncode == 0

    def image_exists(self, image: str) -> bool:
        """Check if an image exists locally."""
        result = subprocess.run(
            [self.docker_cmd, "image", "inspect", image],
            capture_output=True,
            text=True,
        )
        return result.returncode == 0
