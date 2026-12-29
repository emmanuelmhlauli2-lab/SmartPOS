<?php

require_once __DIR__ . "/auth_check.php";
require_once __DIR__ . "/db_connect.php";

// Only administrators can access Business Settings.
if (!isset($_SESSION["role"]) || $_SESSION["role"] !== "admin") {
    http_response_code(403);
    exit("Access denied. Administrators only.");
}

// Prevent browser caching of sensitive settings pages.
header("Cache-Control: no-store, no-cache, must-revalidate, max-age=0");
header("Pragma: no-cache");

$message = "";
$message_type = "";

// Generate CSRF token.
if (empty($_SESSION["csrf_token"])) {
    $_SESSION["csrf_token"] = bin2hex(random_bytes(32));
}

// Escape output.
function e($value)
{
    return htmlspecialchars((string)$value, ENT_QUOTES, "UTF-8");
}

// Retrieve existing business settings.
$stmt = $conn->prepare(
    "SELECT * FROM business_settings LIMIT 1"
);

$stmt->execute();
$result = $stmt->get_result();
$settings = $result->fetch_assoc();
$stmt->close();

// Process submitted settings.
if ($_SERVER["REQUEST_METHOD"] === "POST" &&
    isset($_POST["save_settings"])) {

    $submitted_token = $_POST["csrf_token"] ?? "";

    // Verify CSRF token.
    if (
        !is_string($submitted_token) ||
        !hash_equals($_SESSION["csrf_token"], $submitted_token)
    ) {
        http_response_code(403);
        $message = "Security verification failed. Please reload the page.";
        $message_type = "error";

    } else {

        $business_name = trim($_POST["business_name"] ?? "");
        $business_address = trim($_POST["business_address"] ?? "");
        $phone_number = trim($_POST["phone_number"] ?? "");
        $currency = trim($_POST["currency"] ?? "");

        $allowed_currencies = ["USD", "ZWL", "ZAR"];

        if ($business_name === "") {

            $message = "Business name is required.";
            $message_type = "error";

        } elseif (strlen($business_name) > 150) {

            $message = "Business name is too long.";
            $message_type = "error";

        } elseif (!in_array($currency, $allowed_currencies, true)) {

            $message = "Please select a valid currency.";
            $message_type = "error";

        } else {

            $logo = $settings["logo"] ?? "";
            $new_logo_path = "";
            $upload_error = "";

            // Handle logo upload.
            if (
                isset($_FILES["logo"]) &&
                $_FILES["logo"]["error"] !== UPLOAD_ERR_NO_FILE
            ) {

                if ($_FILES["logo"]["error"] !== UPLOAD_ERR_OK) {

                    $upload_error = "Logo upload failed.";

                } elseif ($_FILES["logo"]["size"] > 2 * 1024 * 1024) {

                    $upload_error = "Logo must not exceed 2MB.";

                } elseif (!is_uploaded_file($_FILES["logo"]["tmp_name"])) {

                    $upload_error = "Invalid uploaded file.";

                } else {

                    // Check actual image information.
                    $image_info = @getimagesize($_FILES["logo"]["tmp_name"]);

                    $allowed_types = [
                        IMAGETYPE_JPEG => [
                            "extension" => "jpg",
                            "mime" => "image/jpeg"
                        ],
                        IMAGETYPE_PNG => [
                            "extension" => "png",
                            "mime" => "image/png"
                        ]
                    ];

                    if ($image_info === false) {

                        $upload_error = "Please select a valid image.";

                    } elseif (!isset($allowed_types[$image_info[2]])) {

                        $upload_error = "Only JPG and PNG images are allowed.";

                    } else {

                        // Verify MIME type.
                        $expected_mime = $allowed_types[$image_info[2]]["mime"];

$mime_type = $image_info["mime"] ?? "";

if ($mime_type !== $expected_mime) {

                            $upload_error = "Invalid image file type.";

                        } else {

                            $upload_directory = __DIR__ . "/uploads";

                            if (
                                !is_dir($upload_directory) ||
                                !is_writable($upload_directory)
                            ) {

                                $upload_error = "Upload folder is unavailable.";

                            } else {

                                $extension = $allowed_types[$image_info[2]]["extension"];

                                $new_name = "logo_" .
                                    bin2hex(random_bytes(16)) .
                                    "." . $extension;

                                $destination = $upload_directory . "/" . $new_name;

                                if (
                                    move_uploaded_file(
                                        $_FILES["logo"]["tmp_name"],
                                        $destination
                                    )
                                ) {

                                    $logo = "uploads/" . $new_name;
                                    $new_logo_path = $destination;

                                } else {

                                    $upload_error = "Could not save the logo.";

                                }
                            }
                        }
                    }
                }
            }

            if ($upload_error !== "") {

                $message = $upload_error;
                $message_type = "error";

            } else {

                try {

                    if ($settings) {

                        // Update existing business settings.
                        $stmt = $conn->prepare(
                            "UPDATE business_settings
                             SET business_name = ?,
                                 business_address = ?,
                                 phone_number = ?,
                                 currency = ?,
                                 logo = ?
                             WHERE setting_id = ?"
                        );

                        $stmt->bind_param(
                            "sssssi",
                            $business_name,
                            $business_address,
                            $phone_number,
                            $currency,
                            $logo,
                            $settings["setting_id"]
                        );

                    } else {

                        // Create business settings if none exist.
                        $stmt = $conn->prepare(
                            "INSERT INTO business_settings
                             (
                                 business_name,
                                 business_address,
                                 phone_number,
                                 currency,
                                 logo
                             )
                             VALUES (?, ?, ?, ?, ?)"
                        );

                        $stmt->bind_param(
                            "sssss",
                            $business_name,
                            $business_address,
                            $phone_number,
                            $currency,
                            $logo
                        );
                    }

                    $stmt->execute();
                    $stmt->close();

                    // Rotate CSRF token after successful save.
                    $_SESSION["csrf_token"] = bin2hex(random_bytes(32));

                    // Redirect to prevent duplicate form submission.
                    $_SESSION["settings_message"] =
                        "Business settings saved successfully!";

                    $_SESSION["settings_message_type"] = "success";

                    header("Location: business_settings.php");
                    exit();

                } catch (mysqli_sql_exception $e) {

                    // Remove newly uploaded logo if database save fails.
                    if (
                        $new_logo_path !== "" &&
                        file_exists($new_logo_path)
                    ) {
                        unlink($new_logo_path);
                    }

                    error_log("Business Settings Error: " . $e->getMessage());

                    $message = "Could not save business settings. Please try again.";
                    $message_type = "error";
                }
            }
        }
    }
}

// Display success message after redirect.
if (isset($_SESSION["settings_message"])) {

    $message = $_SESSION["settings_message"];
    $message_type = $_SESSION["settings_message_type"] ?? "success";

    unset($_SESSION["settings_message"]);
    unset($_SESSION["settings_message_type"]);
}

// Retrieve latest settings.
$stmt = $conn->prepare(
    "SELECT * FROM business_settings LIMIT 1"
);

$stmt->execute();
$result = $stmt->get_result();
$settings = $result->fetch_assoc();
$stmt->close();

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Business Settings - SmartPOS</title>

    <style>

        body {
            font-family: Arial, sans-serif;
            background: #f2f4f7;
            margin: 0;
            padding: 20px;
        }

        .container {
            max-width: 650px;
            margin: 30px auto;
            background: white;
            padding: 25px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.08);
        }

        h1 {
            color: #17365d;
        }

        label {
            font-weight: bold;
        }

        input,
        select {
            width: 100%;
            padding: 11px;
            margin-top: 7px;
            box-sizing: border-box;
            border: 1px solid #ccc;
            border-radius: 5px;
        }

        button {
            background: #17365d;
            color: white;
            border: none;
            padding: 12px 20px;
            border-radius: 5px;
            cursor: pointer;
        }

        button:hover {
            background: #244d80;
        }

        .message {
            padding: 12px;
            margin: 15px 0;
            border-radius: 5px;
        }

        .success {
            background: #d4edda;
            color: #155724;
        }

        .error {
            background: #f8d7da;
            color: #721c24;
        }

        .logo {
            max-width: 150px;
            max-height: 150px;
            margin-top: 10px;
            object-fit: contain;
        }

        .back-link {
            display: inline-block;
            margin-bottom: 15px;
            color: #17365d;
            text-decoration: none;
        }

    </style>

</head>

<body>

<div class="container">

    <h1>SmartPOS Business Settings</h1>

    <a class="back-link" href="dashboard.php">
        ← Back to Dashboard
    </a>

    <hr>

    <h2>Business Information</h2>

    <?php if ($message !== ""): ?>

        <div class="message <?php echo e($message_type); ?>">
            <?php echo e($message); ?>
        </div>

    <?php endif; ?>

    <form method="POST" enctype="multipart/form-data">

        <input
            type="hidden"
            name="csrf_token"
            value="<?php echo e($_SESSION["csrf_token"]); ?>"
        >

        <label>Business Name:</label>

        <input
            type="text"
            name="business_name"
            maxlength="150"
            value="<?php echo e($settings["business_name"] ?? ""); ?>"
            required
        >

        <br><br>

        <label>Business Address:</label>

        <input
            type="text"
            name="business_address"
            value="<?php echo e($settings["business_address"] ?? ""); ?>"
        >

        <br><br>

        <label>Phone Number:</label>

        <input
            type="text"
            name="phone_number"
            value="<?php echo e($settings["phone_number"] ?? ""); ?>"
        >

        <br><br>

        <label>Currency:</label>

        <select name="currency" required>

            <option
                value="USD"
                <?php echo ($settings["currency"] ?? "USD") === "USD" ? "selected" : ""; ?>
            >
                USD - US Dollar
            </option>

            <option
                value="ZWL"
                <?php echo ($settings["currency"] ?? "") === "ZWL" ? "selected" : ""; ?>
            >
                ZWL - Zimbabwe Dollar
            </option>

            <option
                value="ZAR"
                <?php echo ($settings["currency"] ?? "") === "ZAR" ? "selected" : ""; ?>
            >
                ZAR - South African Rand
            </option>

        </select>

        <br><br>

        <label>Business Logo:</label>

        <p>JPG or PNG only. Maximum file size: 2MB.</p>

        <input
            type="file"
            name="logo"
            accept=".jpg,.jpeg,.png,image/jpeg,image/png"
        >

        <br><br>

        <?php if (!empty($settings["logo"])): ?>

            <?php
            $current_logo = $settings["logo"];

            if (
                strpos($current_logo, "uploads/") === 0 &&
                file_exists(__DIR__ . "/" . $current_logo)
            ):
            ?>

                <p><strong>Current Business Logo:</strong></p>

                <img
                    class="logo"
                    src="<?php echo e($current_logo); ?>"
                    alt="Current Business Logo"
                >

                <br><br>

            <?php endif; ?>

        <?php endif; ?>

        <button type="submit" name="save_settings">
            Save Settings
        </button>

    </form>

</div>

</body>

</html>