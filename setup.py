from setuptools import setup, find_packages

with open("README.md", "r") as fh:
    long_description = fh.read()

with open("requirements.txt") as f:
    requirements = [l.strip() for l in f if l.strip() and not l.startswith("#")]

setup(
    name="phantom-pentest",
    version="0.1.0",
    author="PHANTOM Team",
    description="Penetration Hacking & Automated Network Tactical Operations Module",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/phantom/pentest-forge",
    packages=find_packages(),
    classifiers=[
        "Programming Language :: Python :: 3",
        "Operating System :: POSIX :: Linux",
        "Topic :: Security :: Penetration Testing",
    ],
    python_requires=">=3.10",
    install_requires=requirements,
    entry_points={
        "console_scripts": [
            "phantom=src.main:main",
        ],
    },
)
