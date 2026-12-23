"""The AI layer. The rest of the app asks for a move or an explanation and never
knows which provider answered."""

import os

# Attack Stack contacts only the services the user adds. The AI library would otherwise
# look for its own updates once a day, and print an advertisement when it starts.
os.environ["PYDANTIC_AI_NO_VERSION_CHECK"] = "1"
os.environ["PYDANTIC_AI_NO_BANNER"] = "1"
