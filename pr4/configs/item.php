<?php
header('Content-Type: text/html; charset=UTF-8');
$id = $_GET['id'] ?? '';
echo htmlspecialchars(is_string($id) ? $id : '', ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
