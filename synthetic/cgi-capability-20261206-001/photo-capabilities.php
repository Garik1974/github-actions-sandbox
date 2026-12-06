<?php
declare(strict_types=1);
/* Synthetic capability measurement only: no product, database, HTTP or session. */
umask(0077);
$r = ['schema'=>'synthetic.cgi-photo-capabilities/v1', 'status'=>'BLOCKED',
    'sapi'=>PHP_SAPI, 'php'=>PHP_VERSION, 'host_ini_loaded'=>php_ini_loaded_file()!==false,
    'host_ini_scanned'=>php_ini_scanned_files()!==false, 'phase'=>'IDENTITY'];
$root = (string)getenv('PROBE_OWNED_ROOT');
$input = $root.'/f/synthetic.png';
$output = $root.'/f/synthetic.webp';
$dst = null;
$src = null;
function insist(bool $condition, string $reason): void {
    if (!$condition) throw new RuntimeException($reason);
}
function private_dir(string $path, string $root): bool {
    $st = @lstat($path);
    return is_array($st) && ($st['mode'] & 0170000)===0040000
        && ($st['mode'] & 0777)===0700 && $st['uid']===(int)getenv('PROBE_EXPECT_UID')
        && !is_link($path) && realpath($path)===$path
        && ($path===$root || str_starts_with($path,$root.'/'));
}
function ini_bytes(string $value): int {
    $value = trim($value);
    if (!preg_match('/^([0-9]+)([KMG]?)$/i',$value,$m)) return -1;
    $pow = [''=>0,'K'=>1,'M'=>2,'G'=>3][strtoupper($m[2])];
    return (int)$m[1]*(1024**$pow);
}
try {
    insist(PHP_VERSION==='8.3.6' && PHP_SAPI==='cgi-fcgi','PINNED_CGI_IDENTITY_MISMATCH');
    insist(!$r['host_ini_loaded'] && !$r['host_ini_scanned'],'UNEXPECTED_HOST_INI');
    $r['phase']='EFFECTIVE_PROFILE';
    $mods=['pdo','mysqlnd','pdo_mysql','mbstring','ctype','fileinfo','iconv','gd'];
    $r['extensions']=[];
    foreach($mods as $name) $r['extensions'][$name]=extension_loaded($name);
    $functions=['getimagesize','imagecreatefrompng','imagecreatetruecolor',
        'imagealphablending','imagesavealpha','imagecopyresampled','imagewebp',
        'imagedestroy','gd_info','imagetypes'];
    $r['functions']=[];
    foreach($functions as $name) $r['functions'][$name]=function_exists($name);
    $gd=function_exists('gd_info')?gd_info():[];
    $types=function_exists('imagetypes')?imagetypes():0;
    $r['gd_version']=$gd['GD Version']??null;
    $r['png_support']=($gd['PNG Support']??false)===true;
    $r['webp_support']=($gd['WebP Support']??false)===true;
    $r['imagetypes_png']=defined('IMG_PNG') && ($types & IMG_PNG)!==0;
    $r['imagetypes_webp']=defined('IMG_WEBP') && ($types & IMG_WEBP)!==0;
    $r['extension_dir']=(string)ini_get('extension_dir');
    $r['security']=[
        'allow_url_fopen'=>(string)ini_get('allow_url_fopen'),
        'allow_url_include'=>(string)ini_get('allow_url_include'),
        'sendmail_path'=>(string)ini_get('sendmail_path'),
        'disable_functions'=>(string)ini_get('disable_functions'),
        'open_basedir_is_owned_root'=>(string)ini_get('open_basedir')===$root
    ];
    $r['uploads']=[
        'file_uploads'=>filter_var(ini_get('file_uploads'),FILTER_VALIDATE_BOOLEAN),
        'enable_post_data_reading'=>filter_var(ini_get('enable_post_data_reading'),FILTER_VALIDATE_BOOLEAN),
        'upload_max_filesize'=>(string)ini_get('upload_max_filesize'),
        'post_max_size'=>(string)ini_get('post_max_size'),
        'max_file_uploads'=>(int)ini_get('max_file_uploads'),
        'upload_max_bytes'=>ini_bytes((string)ini_get('upload_max_filesize')),
        'post_max_bytes'=>ini_bytes((string)ini_get('post_max_size')),
        'upload_tmp_matches'=>(string)ini_get('upload_tmp_dir')===$root.'/u',
        'sys_temp_matches'=>(string)ini_get('sys_temp_dir')===$root.'/t',
        'root_private'=>private_dir($root,$root),
        'upload_tmp_private'=>private_dir($root.'/u',$root),
        'sys_temp_private'=>private_dir($root.'/t',$root),
        'fixture_dir_private'=>private_dir($root.'/f',$root),
        'upload_tmp_writable'=>is_writable($root.'/u')
    ];
    insist(!in_array(false,$r['extensions'],true),'REQUIRED_EXTENSION_NOT_LOADED');
    insist(!in_array(false,$r['functions'],true),'REQUIRED_GD_FUNCTION_MISSING');
    insist($r['png_support'] && $r['webp_support'] && $r['imagetypes_png']
        && $r['imagetypes_webp'],'GD_PNG_WEBP_SUPPORT_MISSING');
    insist($r['extension_dir']==='/usr/lib/php/20230831','PINNED_EXTENSION_DIRECTORY_MISMATCH');
    insist($r['security']['disable_functions']===(string)getenv('PROBE_EXPECT_DISABLED')
        && $r['security']['allow_url_fopen']==='0'
        && $r['security']['allow_url_include']==='0'
        && $r['security']['sendmail_path']==='/bin/false'
        && $r['security']['open_basedir_is_owned_root'],'EFFECTIVE_SECURITY_PROFILE_MISMATCH');
    foreach(['file_uploads','enable_post_data_reading','upload_tmp_matches','sys_temp_matches',
        'root_private','upload_tmp_private','sys_temp_private','fixture_dir_private','upload_tmp_writable'] as $name)
        insist($r['uploads'][$name]===true,'OWNED_UPLOAD_PROFILE_MISMATCH');
    insist($r['uploads']['upload_max_bytes']>=99 && $r['uploads']['post_max_bytes']>=263
        && $r['uploads']['max_file_uploads']>=1,'EXISTING_UPLOAD_LIMIT_TOO_SMALL');
    $r['phase']='SYNTHETIC_PNG_DECODE';
    $st=lstat($input);
    insist(is_array($st) && !is_link($input) && realpath($input)===$input
        && ($st['mode'] & 0170000)===0100000 && ($st['mode'] & 0777)===0600
        && $st['uid']===(int)getenv('PROBE_EXPECT_UID') && $st['size']===99
        && hash_file('sha256',$input)==='9759a7561b89b9c64c10c419338887baaad02e3742ca14b4ee2427c6b7d4638f',
        'SYNTHETIC_INPUT_IDENTITY_MISMATCH');
    $before=getimagesize($input);
    insist(is_array($before) && $before[0]===32 && $before[1]===32
        && $before[2]===IMAGETYPE_PNG,'SYNTHETIC_PNG_DIMENSION_MISMATCH');
    $src=imagecreatefrompng($input);
    insist($src!==false,'SYNTHETIC_PNG_DECODE_FAILED');
    $dst=imagecreatetruecolor(32,32);
    insist($dst!==false,'GD_TRUECOLOR_FAILED');
    insist(imagealphablending($dst,false) && imagesavealpha($dst,true),'GD_ALPHA_FAILED');
    insist(imagecopyresampled($dst,$src,0,0,0,0,32,32,32,32),'GD_RESAMPLE_FAILED');
    $r['phase']='SYNTHETIC_WEBP_ENCODE';
    insist(!file_exists($output) && !is_link($output),'OUTPUT_ALREADY_EXISTS');
    insist(imagewebp($dst,$output,82),'GD_WEBP_ENCODE_FAILED');
    clearstatcache(true,$output);
    $after=getimagesize($output);
    $st=lstat($output);
    insist(is_array($st) && !is_link($output) && realpath($output)===$output
        && ($st['mode'] & 0170000)===0100000 && ($st['mode'] & 0777)===0600
        && $st['uid']===(int)getenv('PROBE_EXPECT_UID') && $st['size']>0 && $st['size']<=65536,
        'SYNTHETIC_WEBP_OUTPUT_IDENTITY_MISMATCH');
    insist(is_array($after) && $after[0]===32 && $after[1]===32 && $after[2]===IMAGETYPE_WEBP,
        'SYNTHETIC_WEBP_READBACK_FAILED');
    $r['image']=['png_width'=>32,'png_height'=>32,'png_bytes'=>99,
        'png_sha256'=>hash_file('sha256',$input),'webp_width'=>$after[0],'webp_height'=>$after[1],
        'webp_mime'=>$after['mime'],'webp_bytes'=>$st['size'],'webp_sha256'=>hash_file('sha256',$output),
        'quality'=>82,'metadata_source'=>'SYNTHETIC_SOLID_RGB_NO_METADATA',
        'gd_decode_resample_encode'=>true,'webp_encoded_readback'=>true,
        'webp_decoded'=>false];
    $r['status']='PASS';
    $r['phase']='COMPLETE';
} catch(Throwable $e) {
    $r['reason']=preg_match('/^[A-Z0-9_]{1,100}$/',$e->getMessage())?$e->getMessage():'BOUNDED_PHP_PROBE_FAILURE';
    $r['error_type']=get_class($e);
} finally {
    if($src instanceof GdImage) imagedestroy($src);
    if($dst instanceof GdImage) imagedestroy($dst);
}
header('Content-Type: application/json');
echo json_encode($r,JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES);
