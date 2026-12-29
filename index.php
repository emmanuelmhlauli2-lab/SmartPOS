<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="theme-color" content="#17365d">

    <title>SmartPOS - Login</title>

    <!-- PWA Configuration -->
    <link rel="manifest" href="manifest.json">

    <style>
        body {
            font-family: Arial, sans-serif;
            background-color: #f2f4f7;
            text-align: center;
            margin: 0;
        }

        .header {
            background-color: #17365d;
            color: white;
            padding: 25px;
        }

        .container {
            background-color: white;
            width: 350px;
            max-width: calc(100% - 80px);
            margin: 60px auto;
            padding: 30px;
            border-radius: 10px;
            box-shadow: 0 0 10px #ccc;
        }

        .profile-photo {
            width: 120px;
            height: 120px;
            border-radius: 50%;
            object-fit: cover;
            border: 4px solid #17365d;
            margin-bottom: 15px;
        }

        input {
            width: 90%;
            padding: 12px;
            margin: 10px;
            box-sizing: border-box;
        }

        button {
            background-color: #17365d;
            color: white;
            padding: 12px 30px;
            border: none;
            cursor: pointer;
        }

        button:hover {
            background-color: #24558c;
        }
    </style>
</head>

<body>

    <div class="header">
        <h1>SMARTPOS</h1>
        <p>Point of Sale Management System</p>
    </div>

    <div class="container">

        <img src="file_00000000589081f791ac38f1735b342a.png"
             alt="Profile Picture"
             class="profile-photo">

        <h2>Welcome</h2>
        <p>Please login to continue</p>

        <form action="login.php" method="POST">

            <input type="text" name="username"
                   placeholder="Enter Username" required>

            <input type="password" name="password"
                   placeholder="Enter Password" required>

            <button type="submit">Login</button>

        </form>
    </div>

    <!-- Register Service Worker -->
    <script>
        if ("serviceWorker" in navigator) {
            window.addEventListener("load", () => {
                navigator.serviceWorker.register("service-worker.js")
                    .then(() => console.log("SmartPOS service worker registered"))
                    .catch(error => console.error("Service worker error:", error));
            });
        }
    </script>

</body>
</html>