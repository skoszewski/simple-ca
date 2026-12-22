"""The programs for Linux and the image packed from them, for every architecture."""

from .go import PACKAGE_PROGRAMS
from .image import build_images


def quick(args):
    """Build the image, compiling every program for Linux to .build/linux-ARCH/, also those not in the image."""
    build_images(args, [program for programs in PACKAGE_PROGRAMS.values() for program in programs])
