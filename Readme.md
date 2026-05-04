# Deaddictinator

## Introduction

Have you ever wondered to yourself how you could shake an addiction to LLMs?
Well Deaddictinator is the tool for you.

Deaddictinator shuts down your device if you visit a blocked domain.

## Usage

To use Deaddictinator:

1. Set the `BLOCKED_DOMAINS` environment variable to a comma separated list of domains.<br> Example: `openai.com,anthropic.com,claude.ai,chat.openai.com,gemini.google.com,bard.google.com,copilot.microsoft.com,huggingface.co,perplexity.ai,mistral.ai,together.ai,replicate.com,groq.com,cohere.com,stability.ai`.
1. If needed you can set the `BIND_ADDR` environment variable to something other than `127.0.0.1:1080`.
1. Setup a SOCKS proxy configuration within your operating system settings.
1. Enjoy
