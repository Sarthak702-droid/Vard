use crate::runtime::{RuntimeError, Value};
use std::collections::BTreeMap;

fn to_f64(v: &Value) -> Result<f64, RuntimeError> {
    match v {
        Value::Int(n) => Ok(*n as f64),
        Value::Float(f) => Ok(*f),
        _ => Err(RuntimeError::err("type_error", "Expected numeric value")),
    }
}

pub fn sort_values(items: &[Value]) -> Vec<Value> {
    let mut out = items.to_vec();
    out.sort_by(|a, b| match (a, b) {
        (Value::Int(x), Value::Int(y)) => x.cmp(y),
        (Value::Float(x), Value::Float(y)) => x.partial_cmp(y).unwrap_or(std::cmp::Ordering::Equal),
        (Value::Int(x), Value::Float(y)) => (*x as f64).partial_cmp(y).unwrap_or(std::cmp::Ordering::Equal),
        (Value::Float(x), Value::Int(y)) => x.partial_cmp(&(*y as f64)).unwrap_or(std::cmp::Ordering::Equal),
        (Value::Text(x), Value::Text(y)) => x.cmp(y),
        _ => a.display().cmp(&b.display()),
    });
    out
}

pub fn compute_stats_vec(items: &[Value]) -> Result<Vec<f64>, RuntimeError> {
    items.iter().map(to_f64).collect()
}

pub fn call_collections(field: &str, args: &[Value]) -> Result<Value, RuntimeError> {
    match field {
        "counter" => {
            let items = match args.first() {
                Some(Value::List(l)) => l,
                _ => return Err(RuntimeError::err("type_error", "`collections.counter` expects a List")),
            };
            let mut counts: BTreeMap<String, i64> = BTreeMap::new();
            for item in items {
                *counts.entry(item.display()).or_insert(0) += 1;
            }
            Ok(Value::Map(
                counts.into_iter().map(|(k, v)| (k, Value::Int(v))).collect(),
            ))
        }
        "unique" => {
            let items = match args.first() {
                Some(Value::List(l)) => l,
                _ => return Err(RuntimeError::err("type_error", "`collections.unique` expects a List")),
            };
            let mut out: Vec<Value> = Vec::new();
            for item in items {
                if !out.iter().any(|existing| existing.equals(item)) {
                    out.push(item.clone());
                }
            }
            Ok(Value::List(out))
        }
        "sort" => match args.first() {
            Some(Value::List(l)) => Ok(Value::List(sort_values(l))),
            _ => Err(RuntimeError::err("type_error", "`collections.sort` expects a List")),
        },
        "reverse" => match args.first() {
            Some(Value::List(l)) => {
                let mut out = l.clone();
                out.reverse();
                Ok(Value::List(out))
            }
            _ => Err(RuntimeError::err("type_error", "`collections.reverse` expects a List")),
        },
        "zip" => match (args.first(), args.get(1)) {
            (Some(Value::List(a)), Some(Value::List(b))) => {
                let zipped = a
                    .iter()
                    .zip(b.iter())
                    .map(|(x, y)| Value::List(vec![x.clone(), y.clone()]))
                    .collect();
                Ok(Value::List(zipped))
            }
            _ => Err(RuntimeError::err("type_error", "`collections.zip` expects two Lists")),
        },
        "chunk" => {
            let items = match args.first() {
                Some(Value::List(l)) => l,
                _ => return Err(RuntimeError::err("type_error", "`collections.chunk` expects a List")),
            };
            let size = match args.get(1) {
                Some(Value::Int(n)) if *n > 0 => *n as usize,
                _ => return Err(RuntimeError::err("value_error", "`collections.chunk` size must be > 0")),
            };
            Ok(Value::List(
                items.chunks(size).map(|c| Value::List(c.to_vec())).collect(),
            ))
        }
        "flatten" => {
            let items = match args.first() {
                Some(Value::List(l)) => l,
                _ => return Err(RuntimeError::err("type_error", "`collections.flatten` expects a List")),
            };
            let mut out = Vec::new();
            for item in items {
                match item {
                    Value::List(inner) => out.extend(inner.clone()),
                    other => out.push(other.clone()),
                }
            }
            Ok(Value::List(out))
        }
        "sum" => {
            let items = match args.first() {
                Some(Value::List(l)) => l,
                _ => return Err(RuntimeError::err("type_error", "`collections.sum` expects a List")),
            };
            let all_int = items.iter().all(|v| matches!(v, Value::Int(_)));
            if all_int {
                let mut acc: i64 = 0;
                for v in items {
                    if let Value::Int(n) = v {
                        acc = acc.checked_add(*n).ok_or_else(|| RuntimeError::err("overflow", "Sum overflow"))?;
                    }
                }
                Ok(Value::Int(acc))
            } else {
                let nums = compute_stats_vec(items)?;
                Ok(Value::Float(nums.iter().sum()))
            }
        }
        "avg" | "mean" => {
            let items = match args.first() {
                Some(Value::List(l)) => l,
                _ => return Err(RuntimeError::err("type_error", "`collections.avg` expects a List")),
            };
            if items.is_empty() {
                return Err(RuntimeError::err("value_error", "`collections.avg` on empty list"));
            }
            let nums = compute_stats_vec(items)?;
            Ok(Value::Float(nums.iter().sum::<f64>() / nums.len() as f64))
        }
        "median" => {
            let items = match args.first() {
                Some(Value::List(l)) => l,
                _ => return Err(RuntimeError::err("type_error", "`collections.median` expects a List")),
            };
            if items.is_empty() {
                return Err(RuntimeError::err("value_error", "`collections.median` on empty list"));
            }
            let mut nums = compute_stats_vec(items)?;
            nums.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let mid = nums.len() / 2;
            let med = if nums.len() % 2 == 1 {
                nums[mid]
            } else {
                (nums[mid - 1] + nums[mid]) / 2.0
            };
            Ok(Value::Float(med))
        }
        "merge" => match (args.first(), args.get(1)) {
            (Some(Value::Map(a)), Some(Value::Map(b))) => {
                let mut out = a.clone();
                for (k, v) in b {
                    out.insert(k.clone(), v.clone());
                }
                Ok(Value::Map(out))
            }
            _ => Err(RuntimeError::err("type_error", "`collections.merge` expects two Maps")),
        },
        "group_by_key" => {
            let items = match args.first() {
                Some(Value::List(l)) => l,
                _ => return Err(RuntimeError::err("type_error", "`collections.group_by_key` expects a List of Maps")),
            };
            let key = args.get(1).map(|a| a.display()).unwrap_or_default();
            let mut groups: BTreeMap<String, Vec<Value>> = BTreeMap::new();
            for item in items {
                let gkey = match item {
                    Value::Map(m) => m.get(&key).map(|v| v.display()).unwrap_or_else(|| "none".to_string()),
                    Value::Record { fields, .. } => fields.get(&key).map(|v| v.display()).unwrap_or_else(|| "none".to_string()),
                    _ => "none".to_string(),
                };
                groups.entry(gkey).or_default().push(item.clone());
            }
            Ok(Value::Map(
                groups.into_iter().map(|(k, v)| (k, Value::List(v))).collect(),
            ))
        }
        "enumerate" => {
            let items = match args.first() {
                Some(Value::List(l)) => l,
                _ => return Err(RuntimeError::err("type_error", "`collections.enumerate` expects a List")),
            };
            Ok(Value::List(
                items
                    .iter()
                    .enumerate()
                    .map(|(i, v)| {
                        let mut m = BTreeMap::new();
                        m.insert("index".to_string(), Value::Int(i as i64));
                        m.insert("value".to_string(), v.clone());
                        Value::Map(m)
                    })
                    .collect(),
            ))
        }
        "take" => match (args.first(), args.get(1)) {
            (Some(Value::List(l)), Some(Value::Int(n))) => {
                let k = (*n).max(0) as usize;
                Ok(Value::List(l.iter().take(k).cloned().collect()))
            }
            _ => Err(RuntimeError::err("type_error", "`collections.take` expects (List, Int)")),
        },
        "drop" => match (args.first(), args.get(1)) {
            (Some(Value::List(l)), Some(Value::Int(n))) => {
                let k = (*n).max(0) as usize;
                Ok(Value::List(l.iter().skip(k).cloned().collect()))
            }
            _ => Err(RuntimeError::err("type_error", "`collections.drop` expects (List, Int)")),
        },
        "keys" => match args.first() {
            Some(Value::Map(m)) => Ok(Value::List(m.keys().cloned().map(Value::Text).collect())),
            _ => Err(RuntimeError::err("type_error", "`collections.keys` expects a Map")),
        },
        "values" => match args.first() {
            Some(Value::Map(m)) => Ok(Value::List(m.values().cloned().collect())),
            _ => Err(RuntimeError::err("type_error", "`collections.values` expects a Map")),
        },
        "range_step" => match (args.first(), args.get(1), args.get(2)) {
            (Some(Value::Int(a)), Some(Value::Int(b)), Some(Value::Int(step))) if *step != 0 => {
                let mut out = Vec::new();
                let mut i = *a;
                if *step > 0 {
                    while i < *b {
                        out.push(Value::Int(i));
                        i += *step;
                    }
                } else {
                    while i > *b {
                        out.push(Value::Int(i));
                        i += *step;
                    }
                }
                Ok(Value::List(out))
            }
            _ => Err(RuntimeError::err("value_error", "`collections.range_step` expects (start, end, nonzero_step)")),
        },
        _ => Err(RuntimeError::err("undefined", format!("Unknown function 'collections.{field}'"))),
    }
}

pub fn call_math_extra(field: &str, args: &[Value]) -> Result<Option<Value>, RuntimeError> {
    let v = match field {
        "pow" => Value::Float(to_f64(args.first().unwrap_or(&Value::Float(0.0)))?.powf(to_f64(args.get(1).unwrap_or(&Value::Float(1.0)))?)),
        "log" => Value::Float(to_f64(args.first().unwrap_or(&Value::Float(1.0)))?.ln()),
        "log10" => Value::Float(to_f64(args.first().unwrap_or(&Value::Float(1.0)))?.log10()),
        "exp" => Value::Float(to_f64(args.first().unwrap_or(&Value::Float(0.0)))?.exp()),
        "sin" => Value::Float(to_f64(args.first().unwrap_or(&Value::Float(0.0)))?.sin()),
        "cos" => Value::Float(to_f64(args.first().unwrap_or(&Value::Float(0.0)))?.cos()),
        "tan" => Value::Float(to_f64(args.first().unwrap_or(&Value::Float(0.0)))?.tan()),
        "atan2" => Value::Float(to_f64(args.first().unwrap_or(&Value::Float(0.0)))?.atan2(to_f64(args.get(1).unwrap_or(&Value::Float(1.0)))?)),
        "round" => Value::Int(to_f64(args.first().unwrap_or(&Value::Float(0.0)))?.round() as i64),
        "clamp" => {
            let x = to_f64(args.first().unwrap_or(&Value::Float(0.0)))?;
            let lo = to_f64(args.get(1).unwrap_or(&Value::Float(0.0)))?;
            let hi = to_f64(args.get(2).unwrap_or(&Value::Float(1.0)))?;
            if let (Some(Value::Int(_)), Some(Value::Int(_)), Some(Value::Int(_))) = (args.first(), args.get(1), args.get(2)) {
                Value::Int(x.max(lo).min(hi) as i64)
            } else {
                Value::Float(x.max(lo).min(hi))
            }
        }
        "sign" => {
            let x = to_f64(args.first().unwrap_or(&Value::Float(0.0)))?;
            Value::Int(if x > 0.0 { 1 } else if x < 0.0 { -1 } else { 0 })
        }
        "gcd" => match (args.first(), args.get(1)) {
            (Some(Value::Int(a)), Some(Value::Int(b))) => {
                let (mut x, mut y) = (a.abs(), b.abs());
                while y != 0 {
                    let t = y;
                    y = x % y;
                    x = t;
                }
                Value::Int(x)
            }
            _ => return Err(RuntimeError::err("type_error", "`math.gcd` expects two Ints")),
        },
        "lcm" => match (args.first(), args.get(1)) {
            (Some(Value::Int(a)), Some(Value::Int(b))) => {
                if *a == 0 || *b == 0 {
                    Value::Int(0)
                } else {
                    let (mut x, mut y) = (a.abs(), b.abs());
                    while y != 0 {
                        let t = y;
                        y = x % y;
                        x = t;
                    }
                    Value::Int((a.abs() / x) * b.abs())
                }
            }
            _ => return Err(RuntimeError::err("type_error", "`math.lcm` expects two Ints")),
        },
        "is_nan" => Value::Bool(to_f64(args.first().unwrap_or(&Value::Float(0.0)))?.is_nan()),
        "is_inf" => Value::Bool(to_f64(args.first().unwrap_or(&Value::Float(0.0)))?.is_infinite()),
        "pi" => Value::Float(std::f64::consts::PI),
        "e" => Value::Float(std::f64::consts::E),
        "sum" => return call_collections("sum", args).map(Some),
        "mean" => return call_collections("mean", args).map(Some),
        "median" => return call_collections("median", args).map(Some),
        "std_dev" => {
            let items = match args.first() {
                Some(Value::List(l)) => l,
                _ => return Err(RuntimeError::err("type_error", "`math.std_dev` expects a List")),
            };
            if items.is_empty() {
                return Err(RuntimeError::err("value_error", "`math.std_dev` on empty list"));
            }
            let nums = compute_stats_vec(items)?;
            let mean = nums.iter().sum::<f64>() / nums.len() as f64;
            let var = nums.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / nums.len() as f64;
            Value::Float(var.sqrt())
        }
        _ => return Ok(None),
    };
    Ok(Some(v))
}
