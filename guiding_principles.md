# Mission Statement

To provide production-quality software that implements public standards (primarily but not exclusively from the IETF).


# Guiding Principles

1. "Support open standards and good-of-the-internet"
    1. Relevant RFCs should be supported in full.
    2. This does not preclude supporting paywalled or proprietary standards, but doing so will be done at a lower priority or "as needed" basis.
   3. When deciding whether to add support for a non-public standard, ask yourself whether doing so is primarily in the interest of internet security and privacy, or it primarily serves a corporate interest.
2. "Security first": Software development should take a security-first approach, for example, relevant CVEs in both our software and in upstream dependencies should be addressed with urgency. Also, where appropriate, choice of upstream libraries should prioritize those written with a security-first mindset; for example a constant-time base64 encoder / decoder should be preffered over a non-constant-time one, even if the latter has better performance.
3. "Brush the complexity under the rug": Always assume that the maintainers are the subject matter experts and design external APIs so that they require minimal subject-matter-expertise in order to use correctly.
   a. "Secure by default": if, as a maintainer, you find yourself saying "we'll rely on the user to manage the security risk here", then you're probably designing it wrong. The default mode should be secure, even if it has to sacrifice functionality to get it. More advanced, and more dangerous, functionality should be hidden in "hazmat" style APIs.
4. "Design for embedded systems": While LibAttest may of course be used on servers and other large devices, care should be taken to ensure that it is friendly to lightweight devices. Design for embedded systems should be prioritized when possible. This includes optimizing for size of the release binary, build modularity to be able to exclude features not needed by a given application, low memory and CPU usage, and minimizing dependencies on external libraries.
    1. Where large amounts of data are handled, support streaming APIs so that the data does not all need to be held in memory at the same time.
   2. When choosing 3rd party dependencies, consideration should be given to the compiled size of those dependencies, and whether the cargo feature system can be used to only bring the minimum amount of necessary features from those dependencies. (This also has a security benefit, as it reduces the attack surface of the application; you can't get hacked by CVEs in code that you don't use.)
