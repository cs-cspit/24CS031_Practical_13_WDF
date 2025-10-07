<?php
session_start();

$db = new mysqli('localhost', 'root', '');
$dbname = 'securephpcaptive';
$db->query("CREATE DATABASE IF NOT EXISTS $dbname");
$db->select_db($dbname);
$db->query("CREATE TABLE IF NOT EXISTS users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(32) UNIQUE NOT NULL,
            password VARCHAR(255) NOT NULL
            )");

if (!isset($_SESSION['captcha']) || isset($_GET['refresh'])) {
    $_SESSION['captcha'] = substr(str_shuffle('ABCDEFGHKMNPQRSTUVWXYZ23456789'), 0, 6);
}

$form = $_POST['form'] ?? '';
$regMsg = $logMsg = '';
$regValues = ['username' => ''];
$logValues = ['username' => ''];

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['register'])) {
    $form = 'register';
    $name = trim($_POST['username']);
    $password = $_POST['password'] ?? '';
    $captcha = $_POST['captcha'] ?? '';
    $regValues['username'] = htmlspecialchars($name, ENT_QUOTES, 'UTF-8');

    if (!preg_match('/^[A-Za-z ]{3,}$/', $name)) {
        $regMsg = "Enter a valid name (at least 3 letters, only letters and spaces).";
    } elseif (strlen($password) < 8) {
        $regMsg = "Password must be at least 8 characters.";
    } elseif (strcasecmp($captcha, $_SESSION['captcha']) != 0) {
        $regMsg = "Wrong CAPTCHA.";
        $_SESSION['captcha'] = substr(str_shuffle('ABCDEFGHKMNPQRSTUVWXYZ23456789'), 0, 6);
    } else {
        $hash = password_hash($password, PASSWORD_DEFAULT);
        $stmt = $db->prepare("INSERT INTO users (username, password) VALUES (?, ?)");
        $stmt->bind_param("ss", $name, $hash);
        if ($stmt->execute()) {
            $regMsg = "✅ Registration Successful!";
            $regValues['username'] = '';
        } else {
            $regMsg = "⚠️ Username already exists!";
        }
        $stmt->close();
        $_SESSION['captcha'] = substr(str_shuffle('ABCDEFGHKMNPQRSTUVWXYZ23456789'), 0, 6);
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['login'])) {
    $form = 'login';
    $username = trim($_POST['username']);
    $password = $_POST['password'] ?? '';
    $captcha = $_POST['captcha'] ?? '';
    $logValues['username'] = htmlspecialchars($username, ENT_QUOTES, 'UTF-8');

    if (!preg_match('/^[A-Za-z ]{3,}$/', $username)) {
        $logMsg = "Enter a valid name (at least 3 letters, only letters and spaces).";
    } elseif (strlen($password) < 8) {
        $logMsg = "Password must be at least 8 characters.";
    } elseif (strcasecmp($captcha, $_SESSION['captcha']) != 0) {
        $logMsg = "Wrong CAPTCHA.";
        $_SESSION['captcha'] = substr(str_shuffle('ABCDEFGHKMNPQRSTUVWXYZ23456789'), 0, 6);
    } else {
        $stmt = $db->prepare("SELECT password FROM users WHERE username=?");
        $stmt->bind_param("s", $username);
        $stmt->execute();
        $stmt->bind_result($h);
        if ($stmt->fetch() && password_verify($password, $h)) {
            $logMsg = "✅ Login Success!";
        } else {
            $logMsg = "❌ Invalid credentials!";
        }
        $stmt->close();
        $_SESSION['captcha'] = substr(str_shuffle('ABCDEFGHKMNPQRSTUVWXYZ23456789'), 0, 6);
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Secure Auth Portal</title>
    <style>
        body {
            margin: 0;
            background: #e6f3f5;
            font-family: "Poppins", cursive;
        }
        #center {
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            justify-content: center;
            align-items: center;
        }
        .tab-btns {
            display: flex;
            gap: 40px;
            margin-bottom: 54px;
            margin-top: 80px;
        }
        .tab-btns button {
            background: #0097a7;
            color: white;
            font-size: 22px;
            border-radius: 8px;
            border: none;
            padding: 10px 60px;
            cursor: pointer;
            box-shadow: 0 4px 15px rgba(0, 151, 167, 0.3);
            transition: all 0.2s;
            letter-spacing: 0.8px;
        }
        .tab-btns button.active {
            background: white;
            color: #0097a7;
            border: 2px solid #0097a7;
        }
        .tab-btns button:hover {
            background: #00bcd4;
        }
        .theform {
            background: #0097a7;
            color: white;
            border-radius: 15px;
            padding: 40px 60px;
            width: 450px;
            box-shadow: 0 6px 24px rgba(0, 151, 167, 0.25);
            display: flex;
            flex-direction: column;
            gap: 10px;
        }
        label {
            margin-top: 10px;
            font-size: 18px;
        }
        input {
            margin-top: 6px;
            width: 97%;
            height: 42px;
            border-radius: 6px;
            border: none;
            padding: 10px 12px;
            font-size: 15px;
            background: #e0f7fa;
            color: #004d40;
        }
        .captcha-box {
            font-weight: bold;
            background: #fff;
            color: #0097a7;
            padding: 3px 18px;
            letter-spacing: 0.25em;
            border-radius: 7px;
            font-size: 18px;
            margin-left: 6px;
        }
        .err {
            color: #ffe082;
            font-size: 15px;
            margin-top: 10px;
            min-height: 20px;
            text-align: center;
        }
        .succ {
            color: #b9f6ca;
        }
        button[type="submit"] {
            background-color: #00e5ff;
            margin-top: 30px;
            width: 100%;
            height: 45px;
            border-radius: 7px;
            border: none;
            font-size: 18px;
            cursor: pointer;
            color: #004d40;
            font-weight: bold;
        }
        button[type="submit"]:hover {
            background-color: #00acc1;
            color: #fff;
        }
        a.refresh {
            color: #fff;
            float: right;
            font-size: 14px;
            text-decoration: underline;
        }
    </style>
</head>
<body>
    <div id="center">
        <?php if (!$form): ?>
        <div class="tab-btns">
            <form method="post" style="display:inline;">
                <input type="hidden" name="form" value="register">
                <button type="submit">Register</button>
            </form>
            <form method="post" style="display:inline;">
                <input type="hidden" name="form" value="login">
                <button type="submit">Login</button>
            </form>
        </div>
        <?php elseif ($form === "register") : ?>
        <form class="theform" method="post" autocomplete="off" novalidate>
            <input type="hidden" name="form" value="register">
            <label>Enter Name:</label>
            <input type="text" name="username" required value="<?= $regValues['username'] ?>">
            <label>Enter Password:</label>
            <input type="password" name="password" required>
            <label>CAPTCHA: 
                <span class="captcha-box"><?= $_SESSION['captcha'] ?></span>
                <a href="?refresh=1" class="refresh">Refresh</a>
            </label>
            <input type="text" name="captcha" maxlength="6" required>
            <div class="err"><?= htmlspecialchars($regMsg) ?></div>
            <button type="submit" name="register">Register</button>
        </form>
        <?php elseif ($form === "login") : ?>
        <form class="theform" method="post" autocomplete="off" novalidate>
            <input type="hidden" name="form" value="login">
            <label>Enter Name:</label>
            <input type="text" name="username" required value="<?= $logValues['username'] ?>">
            <label>Enter Password:</label>
            <input type="password" name="password" required>
            <label>CAPTCHA: 
                <span class="captcha-box"><?= $_SESSION['captcha'] ?></span>
                <a href="?refresh=1" class="refresh">Refresh</a>
            </label>
            <input type="text" name="captcha" maxlength="6" required>
            <div class="err"><?= htmlspecialchars($logMsg) ?></div>
            <button type="submit" name="login">Login</button>
        </form>
        <?php endif; ?>
    </div>
</body>
</html>
