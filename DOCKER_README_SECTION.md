## Running with Docker (any OS)

Install Docker Desktop (Windows/macOS) or Docker Engine (Linux). From the repo's main folder:

    docker build -t netsurvey .
    docker run --rm -it -v "${PWD}/src/results:/survey/src/results" netsurvey --location "A Hostel" --medium WiFi

For the browser test, build the bigger image once and add --app:

    docker build -t netsurvey-app --build-arg WITH_BROWSER=1 .
    docker run --rm -it -v "${PWD}/src/results:/survey/src/results" netsurvey-app --location "A Hostel" --medium WiFi --app

Results appear in src/results on your computer, as usual.

What is different inside Docker:
- The WiFi name is not recorded (the container cannot see the WiFi adapter).
- On Windows and macOS, Docker runs inside a small Linux VM. Traffic still leaves through your
  computer's network, but DNS goes through Docker's DNS relay first, so DNS times are a little
  higher and are not comparable with runs made without Docker.
- Connection times include a small extra hop (under ~1 ms), which does not affect the proxy rule.
- Tell Docker which connection you are on with --medium; it cannot detect it.
