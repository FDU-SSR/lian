"""Tag the Skill wheel for the platform of its bundled tree-sitter parsers."""
from setuptools import Distribution, setup
from setuptools.command.bdist_wheel import bdist_wheel


class ParserDistribution(Distribution):
    def has_ext_modules(self):
        return True


class ParserWheel(bdist_wheel):
    def get_tag(self):
        return "py3", "none", "linux_x86_64"


setup(distclass=ParserDistribution, cmdclass={"bdist_wheel": ParserWheel})
