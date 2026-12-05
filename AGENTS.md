# Repository Guidelines

## Project Structure

Argus currently contains only this guide and JetBrains IDE metadata in `.idea/`. Application source, tests, and assets have no established locations. When adding the first module, choose the conventional layout for its language and update this guide with the module’s entry point and test location.

## Build, Test, and Local Development

The workspace has no build manifest, dependency list, or test runner. When introducing a toolchain, document the exact commands to install dependencies, run the application, and execute tests from the project root. Identify any required runtime version so another contributor can reproduce the setup.

## Coding Style and Testing

Indentation, file naming, formatter settings, and coverage targets are open choices. Follow the selected language’s conventions and put shared formatting settings in a project-level file. When adding tests, use filenames the chosen runner discovers by default and verify that the documented test command picks them up.

## Commits and Pull Requests

This directory has no Git history from which to infer a commit convention. Once version control is in use, prefer a short, imperative subject such as `Add project entry point`. In a pull request, describe the change and how you verified it. Link a related issue when one exists.

## IDE Configuration

Keep per-user IDE state out of commits. The existing `.idea/.gitignore` covers `workspace.xml`, shelved changes, HTTP client requests, and local data source settings.
