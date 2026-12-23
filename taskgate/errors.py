class Refused(Exception):
    """The gateway says no. `codes` are safe to show to the agent."""

    def __init__(self, *codes: str, counts: bool = True):
        super().__init__(", ".join(codes))
        self.codes = list(codes)
        self.counts = counts  # Whether it brings the task closer to suspension


class Declined(Exception):
    """The company system gave a definite no. Nothing was changed."""


class Unavailable(Exception):
    """No answer, so the outcome is not known."""
