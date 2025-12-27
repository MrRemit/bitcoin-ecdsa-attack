#!/usr/bin/env python3
"""
Setup script for ECDSA SVP Attack Tool
"""

from setuptools import setup, find_packages
import os


def read_file(filename):
    """Read file contents"""
    here = os.path.abspath(os.path.dirname(__file__))
    with open(os.path.join(here, filename), encoding='utf-8') as f:
        return f.read()


setup(
    name='ecdsa-svp-attack',
    version='1.0.0',
    description='Educational tool for demonstrating lattice-based attacks on weak ECDSA signatures',
    long_description=read_file('README.md'),
    long_description_content_type='text/markdown',
    author='Security Research Team',
    author_email='research@example.com',
    url='https://github.com/yourusername/ecdsa-svp-attack',
    license='MIT',

    packages=find_packages(),

    install_requires=[
        'sympy>=1.12',
        'click>=8.1.0',
    ],

    extras_require={
        'dev': [
            'pytest>=7.0.0',
            'pytest-cov>=4.0.0',
            'black>=23.0.0',
            'flake8>=6.0.0',
            'mypy>=1.0.0',
        ],
        'lattice': [
            # Requires system dependencies: libfplll-dev, libmpfr-dev
            # 'fpylll>=0.5.9',
        ],
        'bitcoin': [
            'python-bitcoinlib>=0.12.0',
        ],
    },

    entry_points={
        'console_scripts': [
            'ecdsa-attack=main:main',
        ],
    },

    classifiers=[
        'Development Status :: 4 - Beta',
        'Intended Audience :: Education',
        'Intended Audience :: Science/Research',
        'License :: OSI Approved :: MIT License',
        'Programming Language :: Python :: 3',
        'Programming Language :: Python :: 3.8',
        'Programming Language :: Python :: 3.9',
        'Programming Language :: Python :: 3.10',
        'Programming Language :: Python :: 3.11',
        'Topic :: Security',
        'Topic :: Security :: Cryptography',
        'Topic :: Scientific/Engineering :: Mathematics',
    ],

    python_requires='>=3.8',

    keywords='ecdsa cryptography lattice svp bitcoin security education',

    project_urls={
        'Bug Reports': 'https://github.com/yourusername/ecdsa-svp-attack/issues',
        'Documentation': 'https://github.com/yourusername/ecdsa-svp-attack',
    },
)
