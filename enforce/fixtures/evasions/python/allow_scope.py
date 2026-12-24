# fsguard: allow(whole file?)
import os
os.remove("x")  # EV:py-allow-comment-prev-line

os.remove("y")  # EV:py-after-allow
